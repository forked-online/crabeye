//! Phase 4 SMART: the validated device argument, the exact smartctl argv, and
//! the classification of smartctl's JSON into a health state with the key
//! attributes. `crabeye-sec-helper` runs smartctl as root and returns the
//! classified [`SmartDiskHealth`] (raw smartctl output never leaves the
//! helper); the agent caches each disk's result for [`SMART_CACHE_TTL_MS`].

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// smartctl at a fixed absolute path (the helper never searches `PATH`).
pub const SMARTCTL_PATH: &str = "/usr/sbin/smartctl";

/// A disk's SMART result is reused for this long (smartctl is never polled
/// on the 2 s cadence).
pub const SMART_CACHE_TTL_MS: u64 = 600_000;

/// "Check now" re-runs smartctl for a disk only when its cached result is at
/// least this old (the agent enforces it; a sleeping drive is still not woken).
pub const SMART_REFRESH_MIN_INTERVAL_MS: u64 = 60_000;

/// Longest accepted device path (`/dev/nvme10n12` is 14).
pub const SMART_DEVICE_MAX_LEN: usize = 32;

/// Temperatures at or above these are a Warning (°C) unless the drive is
/// already worse.
pub const SMART_TEMP_WARN_C_ATA: i64 = 60;
pub const SMART_TEMP_WARN_C_NVME: i64 = 70;

/// NVMe "Percentage Used" at or above this is a Warning (endurance nearly spent).
pub const SMART_NVME_WEAR_WARN_PCT: u64 = 90;

/// smartctl exit status bits (smartctl(8), "RETURN VALUES").
pub const SMARTCTL_BIT_CMDLINE: i32 = 1;
pub const SMARTCTL_BIT_OPEN_FAILED: i32 = 1 << 1;
pub const SMARTCTL_BIT_COMMAND_FAILED: i32 = 1 << 2;
pub const SMARTCTL_BIT_DISK_FAILING: i32 = 1 << 3;
pub const SMARTCTL_BIT_PREFAIL_NOW: i32 = 1 << 4;
pub const SMARTCTL_BIT_THRESHOLD_PAST: i32 = 1 << 5;
pub const SMARTCTL_BIT_ERROR_LOG: i32 = 1 << 6;
pub const SMARTCTL_BIT_SELFTEST_LOG: i32 = 1 << 7;

/// NVMe Critical Warning bits that mean the drive is failing: spare below
/// threshold (0x01), reliability degraded (0x04), read-only (0x08), volatile
/// backup failed (0x10). 0x02 (temperature) is a Warning.
pub const NVME_CRITICAL_FAILING_BITS: u64 = 0x01 | 0x04 | 0x08 | 0x10;
pub const NVME_CRITICAL_TEMPERATURE_BIT: u64 = 0x02;

/// Why a device path was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartDeviceError(pub String);

impl fmt::Display for SmartDeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SmartDeviceError {}

/// The one argument smartctl is given besides fixed flags: a device path
/// matching `^/dev/(nvme|sd|vd|hd)[a-z0-9]+$`, at most
/// [`SMART_DEVICE_MAX_LEN`] bytes. (Being a WHOLE disk listed in `/sys/block`
/// is checked by the agent and again by the helper; the pattern alone also
/// admits partitions and NVMe controllers.)
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export)]
pub struct SmartDevice(String);

impl SmartDevice {
    pub fn parse(path: &str) -> Result<Self, SmartDeviceError> {
        let _ = path;
        todo!("P4-M1 green")
    }

    /// `SmartDevice::parse("/dev/" + name)`.
    pub fn from_kernel_name(name: &str) -> Result<Self, SmartDeviceError> {
        let _ = name;
        todo!("P4-M1 green")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `nvme0n1` for `/dev/nvme0n1`.
    pub fn kernel_name(&self) -> &str {
        self.0.strip_prefix("/dev/").unwrap_or(&self.0)
    }
}

impl TryFrom<String> for SmartDevice {
    type Error = SmartDeviceError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        SmartDevice::parse(&value)
    }
}

impl From<SmartDevice> for String {
    fn from(value: SmartDevice) -> Self {
        value.0
    }
}

impl fmt::Display for SmartDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The exact arguments after [`SMARTCTL_PATH`]:
/// `--json=c -n standby -a <device>`. `-n standby` makes smartctl skip (and
/// not spin up) a drive that is asleep; `-a` reads health, attributes and logs.
pub fn smartctl_args(device: &SmartDevice) -> [&str; 5] {
    let _ = device;
    todo!("P4-M1 green")
}

/// A disk's health as Crabeye shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum SmartState {
    Healthy,
    /// Worth a look: reallocated/pending sectors, media errors, wear, heat,
    /// errors logged, a threshold crossed in the past.
    Warning,
    /// The drive says it is failing (overall health FAILED, a prefail
    /// attribute at threshold now, NVMe critical warning).
    Failing,
    /// A hypervisor disk (virtio, QEMU, VMware, Hyper-V, VirtualBox): no
    /// physical SMART to read.
    UnsupportedVirtual,
    /// No smartctl, the helper is Restricted/Unavailable, the device lacks
    /// SMART, or smartctl could not read it.
    Unavailable,
    /// Skipped because the drive is asleep (`-n standby`); retried next cycle.
    Standby,
}

/// The protocol smartctl spoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum SmartProtocol {
    Ata,
    Nvme,
    Scsi,
    Unknown,
}

/// The attributes the Storage tab shows. Each is `None` when the drive or
/// protocol does not report it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SmartAttributes {
    /// `temperature.current`.
    pub temperature_c: Option<i64>,
    /// `power_on_time.hours`.
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    /// ATA attribute 5 raw value.
    pub reallocated_sectors: Option<u64>,
    /// ATA attribute 197 raw value.
    pub pending_sectors: Option<u64>,
    /// ATA attribute 198 raw value.
    pub offline_uncorrectable: Option<u64>,
    /// NVMe "Percentage Used" (may exceed 100).
    pub nvme_percentage_used: Option<u64>,
    pub nvme_available_spare_pct: Option<u64>,
    pub nvme_available_spare_threshold_pct: Option<u64>,
    pub nvme_media_errors: Option<u64>,
    /// NVMe Critical Warning byte.
    pub nvme_critical_warning: Option<u64>,
    pub nvme_unsafe_shutdowns: Option<u64>,
    /// SCSI grown defect list length.
    pub scsi_grown_defects: Option<u64>,
}

/// One disk's SMART result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SmartDiskHealth {
    /// Kernel name (`nvme0n1`); also set for disks never handed to smartctl (`xvda`).
    pub device: String,
    pub state: SmartState,
    pub protocol: SmartProtocol,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub capacity_bytes: Option<u64>,
    /// smartctl's overall-health self-assessment (`smart_status.passed`).
    pub smart_passed: Option<bool>,
    pub attributes: SmartAttributes,
    /// Why the state is Warning or Failing, one line each (empty otherwise).
    pub reasons: Vec<String>,
    /// smartctl's exit status, when it ran.
    pub exit_status: Option<i32>,
    /// When smartctl ran (or the agent decided not to run it), Unix ms.
    pub checked_at_unix_ms: i64,
    /// Why it is Unavailable/UnsupportedVirtual/Standby, or a note.
    pub detail: Option<String>,
}

impl SmartDiskHealth {
    /// A result decided without running smartctl (a virtio disk, the helper
    /// Restricted, a device name smartctl may not be given).
    pub fn without_check(
        device: &str,
        state: SmartState,
        detail: impl Into<String>,
        checked_at_unix_ms: i64,
    ) -> Self {
        Self {
            device: device.to_string(),
            state,
            protocol: SmartProtocol::Unknown,
            model: None,
            serial: None,
            firmware: None,
            capacity_bytes: None,
            smart_passed: None,
            attributes: SmartAttributes::default(),
            reasons: Vec::new(),
            exit_status: None,
            checked_at_unix_ms,
            detail: Some(detail.into()),
        }
    }
}

/// A model or vendor string of a hypervisor disk: contains (case-insensitive)
/// `qemu`, `vbox`, `virtualbox`, `vmware`, `virtual disk`, `virtual hd`,
/// `msft virtual`, `xen`, `virtio` or `bochs`.
pub fn is_virtual_disk_model(text: &str) -> bool {
    let _ = text;
    todo!("P4-M1 green")
}

/// Classify smartctl's JSON (`--json=c` output) and its exit status.
///
/// In order:
/// 0. A negative `exit_status` (smartctl was killed, e.g. by the helper's
///    timeout) -> Unavailable: the output may be cut short.
/// 1. No JSON object -> Unavailable ("smartctl printed no JSON").
/// 2. A virtual model/vendor -> UnsupportedVirtual (even if a hypervisor
///    fakes a SMART log).
/// 3. Exit bit 0 -> Unavailable (command line refused).
/// 4. Exit bit 1 -> Standby when smartctl's messages say STANDBY/SLEEP mode,
///    else Unavailable (could not open/identify the device).
/// 5. `smart_support.available == false` -> Unavailable ("lacks SMART");
///    `smart_support.enabled == false` -> Unavailable ("SMART is disabled").
/// 6. Failing when: exit bit 3, `smart_status.passed == false`, exit bit 4,
///    an ATA attribute with `when_failed == "now"`, an NVMe critical warning
///    in [`NVME_CRITICAL_FAILING_BITS`], or NVMe available spare below its
///    threshold.
/// 7. Warning when: exit bits 5/6/7, reallocated/pending/offline-uncorrectable
///    sectors > 0, NVMe media errors > 0, the NVMe temperature warning bit,
///    NVMe percentage used >= [`SMART_NVME_WEAR_WARN_PCT`], any SCSI grown
///    defects, an ATA attribute with `when_failed == "past"`, or the temperature
///    at or above [`SMART_TEMP_WARN_C_NVME`] (NVMe) / [`SMART_TEMP_WARN_C_ATA`].
/// 8. Healthy when `smart_status.passed == true` or an NVMe health log is
///    present; otherwise Unavailable ("no SMART health data").
///
/// Exit bit 2 (some command failed) never changes the state; it adds a note
/// to `detail`. `reasons` lists every Failing/Warning cause found.
pub fn smart_health_from_smartctl(
    device: &SmartDevice,
    output: &str,
    exit_status: i32,
    checked_at_unix_ms: i64,
) -> SmartDiskHealth {
    let _ = (device, output, exit_status, checked_at_unix_ms);
    todo!("P4-M1 green")
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Trimmed but realistic smartctl 7.x `--json=c` outputs.

    pub const NVME_HEALTHY: &str = r#"{"json_format_version":[1,0],"smartctl":{"version":[7,4],"exit_status":0},"device":{"name":"/dev/nvme0n1","info_name":"/dev/nvme0n1","type":"nvme","protocol":"NVMe"},"model_name":"Samsung SSD 980 PRO 1TB","serial_number":"S5GXNX0T123456","firmware_version":"5B2QGXA7","nvme_total_capacity":1000204886016,"user_capacity":{"blocks":1953525168,"bytes":1000204886016},"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true,"nvme":{"value":0}},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":41,"available_spare":100,"available_spare_threshold":10,"percentage_used":3,"data_units_read":12345678,"data_units_written":23456789,"power_cycles":812,"power_on_hours":5321,"unsafe_shutdowns":41,"media_errors":0,"num_err_log_entries":0},"temperature":{"current":41},"power_cycle_count":812,"power_on_time":{"hours":5321}}"#;

    pub const NVME_WARNING: &str = r#"{"smartctl":{"version":[7,4],"exit_status":64},"device":{"name":"/dev/nvme0n1","type":"nvme","protocol":"NVMe"},"model_name":"WD Blue SN570 1TB","serial_number":"22123A456789","firmware_version":"234110WD","user_capacity":{"bytes":1000204886016},"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true,"nvme":{"value":0}},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":47,"available_spare":96,"available_spare_threshold":10,"percentage_used":92,"power_cycles":2210,"power_on_hours":19876,"unsafe_shutdowns":133,"media_errors":3,"num_err_log_entries":17},"temperature":{"current":47},"power_cycle_count":2210,"power_on_time":{"hours":19876}}"#;

    pub const NVME_CRITICAL: &str = r#"{"smartctl":{"exit_status":8},"device":{"name":"/dev/nvme1n1","type":"nvme","protocol":"NVMe"},"model_name":"Generic NVMe 512GB","smart_support":{"available":true,"enabled":true},"smart_status":{"passed":false,"nvme":{"value":4}},"nvme_smart_health_information_log":{"critical_warning":4,"temperature":52,"available_spare":3,"available_spare_threshold":10,"percentage_used":104,"power_on_hours":30001,"media_errors":912},"temperature":{"current":52},"power_on_time":{"hours":30001}}"#;

    pub const SATA_HEALTHY: &str = r#"{"smartctl":{"version":[7,4],"exit_status":0},"device":{"name":"/dev/sda","info_name":"/dev/sda [SAT]","type":"sat","protocol":"ATA"},"model_family":"Seagate IronWolf","model_name":"ST4000VN008-2DR166","serial_number":"ZDH1ABCD","firmware_version":"SC60","user_capacity":{"blocks":7814037168,"bytes":4000787030016},"rotation_rate":5980,"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},"ata_smart_attributes":{"revision":10,"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"worst":100,"thresh":10,"when_failed":"","raw":{"value":0,"string":"0"}},{"id":9,"name":"Power_On_Hours","value":71,"worst":71,"thresh":0,"when_failed":"","raw":{"value":25612,"string":"25612"}},{"id":194,"name":"Temperature_Celsius","value":34,"worst":45,"thresh":0,"when_failed":"","raw":{"value":34,"string":"34 (0 18 0 0 0)"}},{"id":197,"name":"Current_Pending_Sector","value":100,"worst":100,"thresh":0,"when_failed":"","raw":{"value":0,"string":"0"}},{"id":198,"name":"Offline_Uncorrectable","value":100,"worst":100,"thresh":0,"when_failed":"","raw":{"value":0,"string":"0"}}]},"power_on_time":{"hours":25612},"power_cycle_count":97,"temperature":{"current":34}}"#;

    pub const SATA_FAILING: &str = r#"{"smartctl":{"version":[7,4],"exit_status":24},"device":{"name":"/dev/sda","type":"sat","protocol":"ATA"},"model_name":"WDC WD20EARX-00PASB0","serial_number":"WD-WMAZA1234567","firmware_version":"51.0AB51","user_capacity":{"bytes":2000398934016},"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":false},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":3,"worst":3,"thresh":140,"when_failed":"now","raw":{"value":2896,"string":"2896"}},{"id":9,"name":"Power_On_Hours","value":1,"worst":1,"thresh":0,"when_failed":"","raw":{"value":81234,"string":"81234"}},{"id":197,"name":"Current_Pending_Sector","value":200,"worst":200,"thresh":0,"when_failed":"","raw":{"value":44,"string":"44"}},{"id":198,"name":"Offline_Uncorrectable","value":200,"worst":200,"thresh":0,"when_failed":"","raw":{"value":12,"string":"12"}}]},"power_on_time":{"hours":81234},"temperature":{"current":39}}"#;

    pub const SATA_PAST_HOT: &str = r#"{"smartctl":{"exit_status":32},"device":{"name":"/dev/sdb","type":"sat","protocol":"ATA"},"model_name":"ST8000DM004","smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"worst":100,"thresh":10,"when_failed":"","raw":{"value":0,"string":"0"}},{"id":190,"name":"Airflow_Temperature_Cel","value":38,"worst":30,"thresh":40,"when_failed":"past","raw":{"value":62,"string":"62"}}]},"temperature":{"current":62},"power_on_time":{"hours":100}}"#;

    pub const STANDBY: &str = r#"{"json_format_version":[1,0],"smartctl":{"version":[7,4],"messages":[{"string":"Device is in STANDBY mode, exit(2)","severity":"information"}],"exit_status":2},"device":{"name":"/dev/sdb","info_name":"/dev/sdb [SAT]","type":"sat","protocol":"ATA"}}"#;

    pub const OPEN_FAILED: &str = r#"{"smartctl":{"messages":[{"string":"Smartctl open device: /dev/sdc failed: No such device","severity":"error"}],"exit_status":2},"device":{"name":"/dev/sdc","type":"scsi","protocol":"SCSI"}}"#;

    pub const QEMU_SATA: &str = r#"{"smartctl":{"exit_status":4},"device":{"name":"/dev/sda","type":"sat","protocol":"ATA"},"model_name":"QEMU HARDDISK","serial_number":"QM00001","firmware_version":"2.5+","user_capacity":{"bytes":21474836480},"smart_support":{"available":false}}"#;

    pub const QEMU_NVME_FAKE_LOG: &str = r#"{"smartctl":{"exit_status":0},"device":{"name":"/dev/nvme0n1","type":"nvme","protocol":"NVMe"},"model_name":"QEMU NVMe Ctrl","smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":50,"percentage_used":0,"media_errors":0}}"#;

    pub const NO_SMART_USB: &str = r#"{"smartctl":{"exit_status":4},"device":{"name":"/dev/sdd","type":"scsi","protocol":"SCSI"},"scsi_vendor":"Generic","scsi_product":"USB Flash Disk","smart_support":{"available":false}}"#;

    pub const SMART_DISABLED: &str = r#"{"smartctl":{"exit_status":4},"device":{"name":"/dev/sde","type":"sat","protocol":"ATA"},"model_name":"Old Disk","smart_support":{"available":true,"enabled":false}}"#;

    pub const SCSI_SAS: &str = r#"{"smartctl":{"exit_status":0},"device":{"name":"/dev/sdf","type":"scsi","protocol":"SCSI"},"scsi_vendor":"SEAGATE","scsi_product":"ST600MM0208","scsi_model_name":"SEAGATE ST600MM0208","serial_number":"S0M1ABCD","user_capacity":{"bytes":600127266816},"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},"scsi_grown_defect_list":7,"temperature":{"current":33},"power_on_time":{"hours":40000}}"#;

    pub const CMDLINE: &str = r#"{"smartctl":{"messages":[{"string":"=======> UNRECOGNIZED OPTION: x","severity":"error"}],"exit_status":1}}"#;

    pub const NVME_HOT: &str = r#"{"smartctl":{"exit_status":0},"device":{"name":"/dev/nvme0n1","type":"nvme","protocol":"NVMe"},"model_name":"Fast NVMe","smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":2,"temperature":78,"available_spare":100,"available_spare_threshold":10,"percentage_used":10,"media_errors":0},"temperature":{"current":78}}"#;

    pub const NO_HEALTH: &str = r#"{"smartctl":{"exit_status":4},"device":{"name":"/dev/sdg","type":"sat","protocol":"ATA"},"model_name":"Odd Bridge","smart_support":{"available":true,"enabled":true}}"#;
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    fn dev(p: &str) -> SmartDevice {
        SmartDevice::parse(p).expect(p)
    }

    #[test]
    fn device_paths_are_validated() {
        for ok in [
            "/dev/nvme0n1",
            "/dev/nvme10n12",
            "/dev/sda",
            "/dev/sdaz",
            "/dev/vda",
            "/dev/hda",
            "/dev/sda1",
            "/dev/nvme0",
        ] {
            assert_eq!(SmartDevice::parse(ok).expect(ok).as_str(), ok);
        }
        for bad in [
            "",
            "sda",
            "/dev/",
            "/dev/sd",
            "/dev/SDA",
            "/dev/xvda",
            "/dev/mmcblk0",
            "/dev/dm-0",
            "/dev/mapper/root",
            "/dev/sda;id",
            "/dev/sda id",
            "/dev/sda\n",
            "/dev/../dev/sda",
            "/dev/sda/../sdb",
            "/dev/nvme0n1p1-",
            "-a",
            "/dev/sd-a",
            "/dev/sda\0",
            "/dev/sdä",
            "/proc/self/mem",
        ] {
            assert!(SmartDevice::parse(bad).is_err(), "{bad:?} must be refused");
        }
        let long = format!("/dev/sd{}", "a".repeat(SMART_DEVICE_MAX_LEN));
        assert!(SmartDevice::parse(&long).is_err());
        assert_eq!(dev("/dev/nvme0n1").kernel_name(), "nvme0n1");
        assert_eq!(SmartDevice::from_kernel_name("vda").expect("vda").as_str(), "/dev/vda");
        assert!(SmartDevice::from_kernel_name("../sda").is_err());
        assert!(SmartDevice::from_kernel_name("xvda").is_err());
    }

    #[test]
    fn device_deserialization_validates() {
        let ok: SmartDevice = serde_json::from_str(r#""/dev/sda""#).expect("ok");
        assert_eq!(ok.as_str(), "/dev/sda");
        assert!(serde_json::from_str::<SmartDevice>(r#""/dev/sda; reboot""#).is_err());
        assert_eq!(serde_json::to_string(&ok).expect("ser"), r#""/dev/sda""#);
    }

    #[test]
    fn the_argv_is_exactly_the_contract() {
        assert_eq!(
            smartctl_args(&dev("/dev/nvme0n1")),
            ["--json=c", "-n", "standby", "-a", "/dev/nvme0n1"]
        );
        assert_eq!(SMARTCTL_PATH, "/usr/sbin/smartctl");
        assert_eq!(SMART_CACHE_TTL_MS, 10 * 60 * 1000);
    }

    #[test]
    fn virtual_models() {
        for v in [
            "QEMU HARDDISK",
            "QEMU NVMe Ctrl",
            "VBOX HARDDISK",
            "VMware Virtual disk",
            "Msft Virtual Disk",
            "Virtual HD",
            "Xen Virtual Block",
            "virtio",
            "BOCHS",
        ] {
            assert!(is_virtual_disk_model(v), "{v}");
        }
        for p in ["Samsung SSD 980 PRO 1TB", "ST4000VN008-2DR166", "WDC WD20EARX", ""] {
            assert!(!is_virtual_disk_model(p), "{p}");
        }
    }

    struct Row {
        name: &'static str,
        device: &'static str,
        json: &'static str,
        exit: i32,
        state: SmartState,
        protocol: SmartProtocol,
        reason_has: &'static [&'static str],
        detail_has: Option<&'static str>,
    }

    #[test]
    fn smartctl_classification_table() {
        let rows = [
            Row { name: "nvme healthy", device: "/dev/nvme0n1", json: NVME_HEALTHY, exit: 0, state: SmartState::Healthy, protocol: SmartProtocol::Nvme, reason_has: &[], detail_has: None },
            Row { name: "nvme wear + media errors + error log", device: "/dev/nvme0n1", json: NVME_WARNING, exit: 64, state: SmartState::Warning, protocol: SmartProtocol::Nvme, reason_has: &["92%", "media errors", "error log"], detail_has: None },
            Row { name: "nvme critical warning", device: "/dev/nvme1n1", json: NVME_CRITICAL, exit: 8, state: SmartState::Failing, protocol: SmartProtocol::Nvme, reason_has: &["FAILED", "critical warning", "spare"], detail_has: None },
            Row { name: "nvme hot", device: "/dev/nvme0n1", json: NVME_HOT, exit: 0, state: SmartState::Warning, protocol: SmartProtocol::Nvme, reason_has: &["temperature"], detail_has: None },
            Row { name: "sata healthy", device: "/dev/sda", json: SATA_HEALTHY, exit: 0, state: SmartState::Healthy, protocol: SmartProtocol::Ata, reason_has: &[], detail_has: None },
            Row { name: "sata failing", device: "/dev/sda", json: SATA_FAILING, exit: 24, state: SmartState::Failing, protocol: SmartProtocol::Ata, reason_has: &["FAILED", "Reallocated_Sector_Ct", "pending"], detail_has: None },
            Row { name: "sata threshold in the past + hot", device: "/dev/sdb", json: SATA_PAST_HOT, exit: 32, state: SmartState::Warning, protocol: SmartProtocol::Ata, reason_has: &["Airflow_Temperature_Cel", "62"], detail_has: None },
            Row { name: "standby", device: "/dev/sdb", json: STANDBY, exit: 2, state: SmartState::Standby, protocol: SmartProtocol::Ata, reason_has: &[], detail_has: Some("asleep") },
            Row { name: "open failed", device: "/dev/sdc", json: OPEN_FAILED, exit: 2, state: SmartState::Unavailable, protocol: SmartProtocol::Scsi, reason_has: &[], detail_has: Some("No such device") },
            Row { name: "qemu sata", device: "/dev/sda", json: QEMU_SATA, exit: 4, state: SmartState::UnsupportedVirtual, protocol: SmartProtocol::Ata, reason_has: &[], detail_has: Some("QEMU HARDDISK") },
            Row { name: "qemu nvme fakes a log", device: "/dev/nvme0n1", json: QEMU_NVME_FAKE_LOG, exit: 0, state: SmartState::UnsupportedVirtual, protocol: SmartProtocol::Nvme, reason_has: &[], detail_has: Some("QEMU NVMe Ctrl") },
            Row { name: "usb stick lacks smart", device: "/dev/sdd", json: NO_SMART_USB, exit: 4, state: SmartState::Unavailable, protocol: SmartProtocol::Scsi, reason_has: &[], detail_has: Some("lacks SMART") },
            Row { name: "smart disabled", device: "/dev/sde", json: SMART_DISABLED, exit: 4, state: SmartState::Unavailable, protocol: SmartProtocol::Ata, reason_has: &[], detail_has: Some("disabled") },
            Row { name: "sas grown defects", device: "/dev/sdf", json: SCSI_SAS, exit: 0, state: SmartState::Warning, protocol: SmartProtocol::Scsi, reason_has: &["grown defect"], detail_has: None },
            Row { name: "command line refused", device: "/dev/sda", json: CMDLINE, exit: 1, state: SmartState::Unavailable, protocol: SmartProtocol::Unknown, reason_has: &[], detail_has: Some("command line") },
            Row { name: "no health data", device: "/dev/sdg", json: NO_HEALTH, exit: 4, state: SmartState::Unavailable, protocol: SmartProtocol::Ata, reason_has: &[], detail_has: Some("no SMART health data") },
            Row { name: "not json", device: "/dev/sda", json: "smartctl: command not found", exit: 127, state: SmartState::Unavailable, protocol: SmartProtocol::Unknown, reason_has: &[], detail_has: Some("no JSON") },
            Row { name: "json array, not object", device: "/dev/sda", json: "[1,2]", exit: 0, state: SmartState::Unavailable, protocol: SmartProtocol::Unknown, reason_has: &[], detail_has: Some("no JSON") },
        ];
        for r in rows {
            let h = smart_health_from_smartctl(&dev(r.device), r.json, r.exit, 1_766_620_800_000);
            assert_eq!(h.state, r.state, "{}: {h:?}", r.name);
            assert_eq!(h.protocol, r.protocol, "{}", r.name);
            assert_eq!(h.device, dev(r.device).kernel_name(), "{}", r.name);
            assert_eq!(h.checked_at_unix_ms, 1_766_620_800_000);
            assert_eq!(h.exit_status, Some(r.exit), "{}", r.name);
            for needle in r.reason_has {
                assert!(
                    h.reasons.iter().any(|x| x.contains(needle)),
                    "{}: no reason mentions {needle:?}: {:?}",
                    r.name,
                    h.reasons
                );
            }
            if matches!(r.state, SmartState::Healthy) {
                assert!(h.reasons.is_empty(), "{}: {:?}", r.name, h.reasons);
            }
            if let Some(d) = r.detail_has {
                let detail = h.detail.clone().unwrap_or_default();
                assert!(detail.contains(d), "{}: detail {detail:?} lacks {d:?}", r.name);
            }
        }
    }

    #[test]
    fn key_attributes_are_extracted() {
        let n = smart_health_from_smartctl(&dev("/dev/nvme0n1"), NVME_HEALTHY, 0, 1);
        assert_eq!(n.model.as_deref(), Some("Samsung SSD 980 PRO 1TB"));
        assert_eq!(n.serial.as_deref(), Some("S5GXNX0T123456"));
        assert_eq!(n.firmware.as_deref(), Some("5B2QGXA7"));
        assert_eq!(n.capacity_bytes, Some(1_000_204_886_016));
        assert_eq!(n.smart_passed, Some(true));
        let a = &n.attributes;
        assert_eq!(a.temperature_c, Some(41));
        assert_eq!(a.power_on_hours, Some(5321));
        assert_eq!(a.power_cycles, Some(812));
        assert_eq!(a.nvme_percentage_used, Some(3));
        assert_eq!(a.nvme_available_spare_pct, Some(100));
        assert_eq!(a.nvme_available_spare_threshold_pct, Some(10));
        assert_eq!(a.nvme_media_errors, Some(0));
        assert_eq!(a.nvme_critical_warning, Some(0));
        assert_eq!(a.nvme_unsafe_shutdowns, Some(41));
        assert_eq!(a.reallocated_sectors, None);

        let s = smart_health_from_smartctl(&dev("/dev/sda"), SATA_FAILING, 24, 1);
        assert_eq!(s.smart_passed, Some(false));
        assert_eq!(s.attributes.reallocated_sectors, Some(2896));
        assert_eq!(s.attributes.pending_sectors, Some(44));
        assert_eq!(s.attributes.offline_uncorrectable, Some(12));
        assert_eq!(s.attributes.power_on_hours, Some(81_234));
        assert_eq!(s.attributes.temperature_c, Some(39));
        assert_eq!(s.attributes.nvme_percentage_used, None);

        let sas = smart_health_from_smartctl(&dev("/dev/sdf"), SCSI_SAS, 0, 1);
        assert_eq!(sas.model.as_deref(), Some("SEAGATE ST600MM0208"));
        assert_eq!(sas.attributes.scsi_grown_defects, Some(7));

        let usb = smart_health_from_smartctl(&dev("/dev/sdd"), NO_SMART_USB, 4, 1);
        assert_eq!(usb.model.as_deref(), Some("Generic USB Flash Disk"), "vendor + product");
    }

    #[test]
    fn exit_bit_two_only_adds_a_note() {
        let h = smart_health_from_smartctl(&dev("/dev/sda"), SATA_HEALTHY, SMARTCTL_BIT_COMMAND_FAILED, 1);
        assert_eq!(h.state, SmartState::Healthy);
        assert!(h.detail.unwrap_or_default().contains("command"), "a note about the failed command");
    }

    #[test]
    fn exit_bits_alone_can_fail_or_warn_a_passing_drive() {
        let fail = smart_health_from_smartctl(&dev("/dev/sda"), SATA_HEALTHY, SMARTCTL_BIT_DISK_FAILING, 1);
        assert_eq!(fail.state, SmartState::Failing);
        let prefail = smart_health_from_smartctl(&dev("/dev/sda"), SATA_HEALTHY, SMARTCTL_BIT_PREFAIL_NOW, 1);
        assert_eq!(prefail.state, SmartState::Failing);
        for bit in [SMARTCTL_BIT_THRESHOLD_PAST, SMARTCTL_BIT_ERROR_LOG, SMARTCTL_BIT_SELFTEST_LOG] {
            let w = smart_health_from_smartctl(&dev("/dev/sda"), SATA_HEALTHY, bit, 1);
            assert_eq!(w.state, SmartState::Warning, "bit {bit}");
            assert!(!w.reasons.is_empty());
        }
        // A negative status (killed: the helper's timeout) is Unavailable even
        // with JSON: the output may be cut short.
        let killed = smart_health_from_smartctl(&dev("/dev/sda"), SATA_HEALTHY, -9, 1);
        assert_eq!(killed.state, SmartState::Unavailable);
    }

    #[test]
    fn without_check_builds_a_plain_row() {
        let h = SmartDiskHealth::without_check("vda", SmartState::UnsupportedVirtual, "virtio disk", 7);
        assert_eq!(h.device, "vda");
        assert_eq!(h.state, SmartState::UnsupportedVirtual);
        assert_eq!(h.detail.as_deref(), Some("virtio disk"));
        assert_eq!(h.exit_status, None);
        assert!(h.reasons.is_empty());
    }

    #[test]
    fn states_on_the_wire() {
        assert_eq!(serde_json::to_string(&SmartState::UnsupportedVirtual).expect("ser"), r#""UnsupportedVirtual""#);
        let h = smart_health_from_smartctl(&dev("/dev/nvme0n1"), NVME_WARNING, 64, 5);
        let text = serde_json::to_string(&h).expect("ser");
        assert_eq!(serde_json::from_str::<SmartDiskHealth>(&text).expect("de"), h);
    }
}
