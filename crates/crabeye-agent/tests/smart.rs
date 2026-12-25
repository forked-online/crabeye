//! P4-M3: SMART in the agent: virtual disks decided without the helper,
//! the 10-minute cache (Standby included), the 60 s "Check now" floor, one
//! helper run at a time, no reads while the topic is off, and the helper's
//! probe states (missing smartctl, not root, too old). Fake helper only.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crabeye_agent::actions::BoxFuture;
use crabeye_agent::security::helper::{CallError, SecHelper};
use crabeye_agent::security::ProbeStates;
use crabeye_agent::storage::smart::{SMART_HELPER_TOO_OLD, SMART_NOT_FOR_DEVICE, SMART_VIRTIO};
use crabeye_agent::storage::{run_topic, StorageModule};
use crabeye_proto::firewall::FirewallBackend;
use crabeye_proto::sec_helper::{HelperError, HelperErrorKind, HelperOp, HelperProbe, HelperResult};
use crabeye_proto::smart::fixtures;
use crabeye_proto::{
    smart_health_from_smartctl, AgentMessage, DiskInfo, ModuleState, SmartDevice, SmartState,
    StorageSnapshot,
};
use support::storage_tree::Tree;
use tokio::sync::mpsc;

type Answer = Box<dyn Fn(&str) -> Result<HelperResult, CallError> + Send + Sync>;

/// Answers `SmartRead` from canned smartctl JSON (classified like the
/// helper does), counts calls and the most that ran at once.
struct FakeHelper {
    calls: Mutex<Vec<String>>,
    running: AtomicUsize,
    max_running: AtomicUsize,
    delay: Duration,
    answer: Answer,
}

impl FakeHelper {
    fn new(delay: Duration) -> Arc<Self> {
        Self::with(delay, |dev| {
            let (json, code) = match dev {
                "/dev/nvme0n1" => (fixtures::NVME_HEALTHY, 0),
                "/dev/sda" => (fixtures::SATA_FAILING, 24),
                "/dev/sdb" => (fixtures::STANDBY, 2),
                _ => (fixtures::OPEN_FAILED, 2),
            };
            let d = SmartDevice::parse(dev).expect("dev");
            Ok(HelperResult::Smart(smart_health_from_smartctl(&d, json, code, crabeye_agent::actions::now_unix_ms())))
        })
    }

    fn with(delay: Duration, answer: impl Fn(&str) -> Result<HelperResult, CallError> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            running: AtomicUsize::new(0),
            max_running: AtomicUsize::new(0),
            delay,
            answer: Box::new(answer),
        })
    }

    fn reads(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }
}

impl SecHelper for FakeHelper {
    fn call<'a>(&'a self, op: HelperOp) -> BoxFuture<'a, Result<HelperResult, CallError>> {
        Box::pin(async move {
            let HelperOp::SmartRead { device } = op else {
                return Err(CallError::Restricted(format!("unexpected op {op:?}")));
            };
            self.calls.lock().expect("lock").push(device.as_str().to_string());
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            (self.answer)(device.as_str())
        })
    }
}

/// nvme0n1 (real), sda (SATA), sdb (asleep), vda (virtio), xvda (Xen),
/// a QEMU SATA disk sdq and an SD card mmcblk0.
fn tree() -> Tree {
    let t = Tree::new();
    t.disk("nvme0n1", 259, 0, 1000, Some("Samsung SSD 980 PRO 1TB"), None, false);
    t.disk("sda", 8, 0, 1000, Some("WDC WD20EARX-00PASB0"), Some("ATA"), true);
    t.disk("sdb", 8, 16, 1000, Some("ST8000DM004"), Some("ATA"), true);
    t.disk("vda", 254, 0, 1000, None, Some("0x1af4"), false);
    t.disk("xvda", 202, 0, 1000, None, None, false);
    t.disk("sdq", 65, 0, 1000, Some("QEMU HARDDISK"), Some("ATA"), true);
    t.disk("mmcblk0", 179, 0, 1000, None, None, false);
    t.mountinfo("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n");
    t
}

fn module(t: &Tree, helper: Arc<FakeHelper>) -> Arc<StorageModule> {
    let m = StorageModule::for_root(Some(t.root.clone())).with_helper(helper);
    m.set_smart_probe(ModuleState::Available, None);
    Arc::new(m)
}

fn disk<'a>(s: &'a StorageSnapshot, name: &str) -> &'a DiskInfo {
    s.disks.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no disk {name}"))
}

fn state(s: &StorageSnapshot, name: &str) -> Option<SmartState> {
    disk(s, name).smart.as_ref().map(|h| h.state)
}

/// Run reads now and wait until the reader is done.
async fn read_now(m: &Arc<StorageModule>, min_age_ms: u64) -> bool {
    let started = m.schedule_smart(min_age_ms);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && m.smart_reading() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    started
}

#[tokio::test]
async fn virtual_and_unsupported_disks_are_decided_without_the_helper() {
    let t = tree();
    let h = FakeHelper::new(Duration::ZERO);
    let m = module(&t, h.clone());
    m.snapshot().await;
    read_now(&m, 0).await;
    let s = m.snapshot().await;
    for (name, want) in [
        ("vda", SmartState::UnsupportedVirtual),
        ("xvda", SmartState::UnsupportedVirtual),
        ("sdq", SmartState::UnsupportedVirtual),
        ("mmcblk0", SmartState::Unavailable),
    ] {
        assert_eq!(state(&s, name), Some(want), "{name}");
    }
    assert_eq!(disk(&s, "vda").smart.as_ref().and_then(|h| h.detail.as_deref()), Some(SMART_VIRTIO));
    assert_eq!(disk(&s, "mmcblk0").smart.as_ref().and_then(|h| h.detail.as_deref()), Some(SMART_NOT_FOR_DEVICE));
    let mut reads = h.reads();
    reads.sort();
    assert_eq!(reads, vec!["/dev/nvme0n1", "/dev/sda", "/dev/sdb"], "only real disks reach the helper");
    assert_eq!(state(&s, "nvme0n1"), Some(SmartState::Healthy));
    assert_eq!(state(&s, "sda"), Some(SmartState::Failing));
    assert_eq!(state(&s, "sdb"), Some(SmartState::Standby));
    assert_eq!(s.smart_state, ModuleState::Available);
    assert_eq!(disk(&s, "sda").smart.as_ref().and_then(|h| h.serial.as_deref()), Some("WD-WMAZA1234567"));
}

#[tokio::test]
async fn smart_is_never_read_without_the_topic_and_starts_as_not_checked() {
    let t = tree();
    let h = FakeHelper::new(Duration::ZERO);
    let m = module(&t, h.clone());
    let s = m.snapshot().await;
    assert_eq!(state(&s, "sda"), None, "not checked yet");
    assert_eq!(state(&s, "vda"), Some(SmartState::UnsupportedVirtual));
    m.refresh_smart();
    tokio::time::sleep(Duration::from_millis(100)).await;
    m.snapshot().await;
    assert!(h.reads().is_empty(), "no SMART read while the Storage topic is off");
}

#[tokio::test]
async fn results_are_cached_for_the_ttl_standby_included() {
    let t = tree();
    let h = FakeHelper::new(Duration::ZERO);
    let m = {
        let mut m = StorageModule::for_root(Some(t.root.clone())).with_helper(h.clone());
        m.smart_ttl_ms = 300;
        m.set_smart_probe(ModuleState::Available, None);
        Arc::new(m)
    };
    m.snapshot().await;
    assert!(read_now(&m, m.smart_ttl_ms).await);
    assert_eq!(h.reads().len(), 3);
    m.snapshot().await;
    assert!(!read_now(&m, m.smart_ttl_ms).await, "a second pass within the TTL runs nothing");
    assert_eq!(h.reads().len(), 3);
    tokio::time::sleep(Duration::from_millis(350)).await;
    m.snapshot().await;
    assert!(read_now(&m, m.smart_ttl_ms).await);
    let reads = h.reads();
    assert_eq!(reads.len(), 6, "every disk re-read after the TTL: {reads:?}");
    assert_eq!(reads.iter().filter(|r| r.as_str() == "/dev/sdb").count(), 2, "the sleeping drive only after the TTL");
}

#[tokio::test]
async fn check_now_respects_the_60_second_floor() {
    let t = tree();
    let h = FakeHelper::new(Duration::ZERO);
    let m = module(&t, h.clone());
    m.snapshot().await;
    read_now(&m, m.smart_ttl_ms).await;
    let n = h.reads().len();
    m.snapshot().await;
    assert!(!read_now(&m, m.smart_refresh_min_ms).await, "results younger than 60 s are kept");
    assert_eq!(h.reads().len(), n);
    // Once the floor has passed, Check now re-reads.
    assert!(read_now(&m, 0).await);
    assert_eq!(h.reads().len(), 2 * n);
}

#[tokio::test]
async fn one_helper_run_at_a_time() {
    let t = tree();
    let h = FakeHelper::new(Duration::from_millis(80));
    let m = module(&t, h.clone());
    m.snapshot().await;
    assert!(m.schedule_smart(0));
    assert!(!m.schedule_smart(0), "a second pass while one runs is not started");
    read_now(&m, 0).await;
    assert_eq!(h.max_running.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn helper_states_without_a_read() {
    // smartctl missing.
    let t = tree();
    let h = FakeHelper::new(Duration::ZERO);
    let m = module(&t, h.clone());
    m.set_smart_probe(
        ModuleState::Unavailable,
        Some("smartctl is not installed (package smartmontools)".into()),
    );
    m.snapshot().await;
    assert!(!read_now(&m, 0).await);
    let s = m.snapshot().await;
    assert_eq!(s.smart_state, ModuleState::Unavailable);
    assert!(s.smart_detail.as_deref().is_some_and(|d| d.contains("smartmontools")));
    assert_eq!(state(&s, "sda"), Some(SmartState::Unavailable));
    assert!(disk(&s, "sda").smart.as_ref().and_then(|h| h.detail.as_deref()).is_some_and(|d| d.contains("smartmontools")));
    assert_eq!(m.smart_capability().await, ModuleState::Unavailable);
    // Not root / no sudo rights.
    m.set_smart_probe(ModuleState::Restricted, Some("no sudo rights for crabeye-sec-helper".into()));
    let s = m.snapshot().await;
    assert_eq!(s.smart_state, ModuleState::Restricted);
    assert_eq!(state(&s, "sda"), Some(SmartState::Unavailable));
    assert_eq!(m.smart_capability().await, ModuleState::Restricted);
    assert!(h.reads().is_empty());
    // No helper at all.
    let bare = StorageModule::for_root(Some(t.root.clone()));
    let s = bare.snapshot().await;
    assert_eq!(s.smart_state, ModuleState::Unavailable);
    assert_eq!(bare.smart_capability().await, ModuleState::Unavailable);
    assert_eq!(state(&s, "vda"), Some(SmartState::UnsupportedVirtual));
    assert_eq!(state(&s, "sda"), Some(SmartState::Unavailable));
}

#[tokio::test]
async fn an_older_helper_reads_unavailable_too_old() {
    let old = r#"{"helper_version":"0.1.0","privileged":true,"test_mode":false,"fail2ban":"Available","fail2ban_detail":null,"firewall":"Available","firewall_detail":null,"backend":"Ufw"}"#;
    let p: HelperProbe = serde_json::from_str(old).expect("probe");
    let states = ProbeStates::from_probe(Ok(p));
    assert_eq!(states.smart, ModuleState::Unavailable);
    assert_eq!(states.smart_detail.as_deref(), Some(SMART_HELPER_TOO_OLD));
    let fresh = HelperProbe {
        helper_version: "0.1.0".into(),
        privileged: true,
        test_mode: false,
        fail2ban: ModuleState::Available,
        fail2ban_detail: None,
        firewall: ModuleState::Available,
        firewall_detail: None,
        backend: FirewallBackend::Ufw,
        smart: ModuleState::Available,
        smart_detail: None,
    };
    let states = ProbeStates::from_probe(Ok(fresh));
    assert_eq!((states.smart, states.smart_detail), (ModuleState::Available, None));
    let states = ProbeStates::from_probe(Err(CallError::Unavailable("crabeye-sec-helper is not installed".into())));
    assert_eq!(states.smart, ModuleState::Unavailable);
    assert_eq!(states.smart_detail.as_deref(), Some("crabeye-sec-helper is not installed"));

    // A helper that does not know SmartRead answers `invalid` "unknown variant".
    let t = tree();
    let h = FakeHelper::with(Duration::ZERO, |_| {
        Err(CallError::Helper(HelperError {
            kind: HelperErrorKind::Invalid,
            message: "unknown variant `SmartRead`, expected one of `Probe`, ...".into(),
        }))
    });
    let m = module(&t, h.clone());
    m.snapshot().await;
    read_now(&m, 0).await;
    let s = m.snapshot().await;
    let sda = disk(&s, "sda").smart.as_ref().expect("result");
    assert_eq!(sda.state, SmartState::Unavailable);
    assert_eq!(sda.detail.as_deref(), Some(SMART_HELPER_TOO_OLD));
}

#[tokio::test]
async fn the_topic_reads_smart_and_sends_the_results() {
    let t = tree();
    let h = FakeHelper::new(Duration::from_millis(20));
    let m = module(&t, h.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(run_topic(m.clone(), move |msg| {
        let _ = tx.send(msg);
    }));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut done = false;
    while Instant::now() < deadline && !done {
        if let Ok(Some(AgentMessage::StorageSnapshot(s))) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
            done = ["nvme0n1", "sda", "sdb"].iter().all(|n| state(&s, n).is_some());
        }
    }
    assert!(done, "a snapshot with every disk's SMART result follows the reads");
    let n = h.reads().len();
    assert_eq!(n, 3);
    // Check now within 60 s: no read, but a snapshot answers it.
    while rx.try_recv().is_ok() {}
    m.refresh_smart();
    let got = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
    assert!(matches!(got, Ok(Some(AgentMessage::StorageSnapshot(_)))), "{got:?}");
    assert_eq!(h.reads().len(), n);
    task.abort();
}
