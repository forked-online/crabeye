//! M3: guarded `SignalProcess` runner — fixture guardrails + real disposable child.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crabeye_agent::actions::{ActionRunner, NixSignalSender, SignalGuard, SignalSender, Verdict};
use crabeye_agent::procfs::{ProcFs, ProcessCollector, SelfIdentity};
use crabeye_proto::{ActionRequest, ActionStatus, Signal};
use nix::errno::Errno;

// ---- helpers --------------------------------------------------------------

/// Records signals instead of delivering them, so fixture pids never reach `kill(2)`.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<(u32, Signal)>>,
    fail_with: Option<Errno>,
}

impl SignalSender for &Recorder {
    fn send(&self, pid: u32, signal: Signal) -> Result<(), Errno> {
        if let Some(e) = self.fail_with {
            return Err(e);
        }
        self.sent.lock().expect("lock").push((pid, signal));
        Ok(())
    }
}

impl Recorder {
    fn sent(&self) -> Vec<(u32, Signal)> {
        self.sent.lock().expect("lock").clone()
    }
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/proc_sample")
}

/// Fixture tree plus extra processes named like protected daemons (pid > 1).
fn extended_fixture() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tempdir");
    copy_tree(&fixture_root(), tmp.path());
    for (pid, comm, cgroup) in [
        (3000, "systemd", "0::/user.slice\n"),
        (3100, "crabeye-agent", "0::/user.slice\n"),
        (3200, "crabeye-hub", "0::/user.slice\n"),
        (3300, "init", "0::/user.slice\n"),
        // Cross-phase guardrail (Neon M2): runtimes, bus and network daemons,
        // the kernel's 15-byte comm truncation, and a plain worker living in
        // a protected unit's cgroup.
        (3400, "dockerd", "0::/system.slice/docker.service\n"),
        (3410, "containerd", "0::/system.slice/containerd.service\n"),
        (3420, "systemd-journal", "0::/system.slice/systemd-journald.service\n"),
        (3430, "systemd-resolve", "0::/system.slice/systemd-resolved.service\n"),
        (3440, "dbus-daemon", "0::/system.slice/dbus.service\n"),
        (3450, "dbus-broker", "0::/system.slice/dbus-broker.service\n"),
        (3460, "NetworkManager", "0::/system.slice/NetworkManager.service\n"),
        (3470, "crabeye-sec-hel", "0::/system.slice/crabeye-agent.service\n"),
        (3480, "worker", "0::/system.slice/docker.service\n"),
    ] {
        let dir = tmp.path().join(format!("proc/{pid}"));
        std::fs::create_dir_all(dir.join("fd")).expect("mkdir");
        std::fs::write(
            dir.join("stat"),
            format!("{pid} ({comm}) S 1 {pid} {pid} 0 -1 0 0 0 0 0 5 5 0 0 20 0 1 0 {start} 1000 100 0\n", start = pid * 10),
        )
        .expect("stat");
        std::fs::write(
            dir.join("status"),
            format!("Name:\t{comm}\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nVmSize:\t 1000 kB\nCapEff:\t0000000000000000\nCapPrm:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\n"),
        )
        .expect("status");
        std::fs::write(dir.join("cmdline"), format!("{comm}\0--user\0")).expect("cmdline");
        std::fs::write(dir.join("cgroup"), cgroup).expect("cgroup");
    }
    tmp
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let ty = entry.file_type().expect("type");
        let to = dst.join(entry.file_name());
        if ty.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(entry.path()).expect("readlink"), &to)
                .expect("symlink");
        } else if ty.is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy");
        }
    }
}

fn fs_at(tmp: &tempfile::TempDir) -> ProcFs {
    ProcFs::new(tmp.path().join("proc"), tmp.path().join("etc"))
}

const OUTSIDER: SelfIdentity = SelfIdentity {
    pid: 999_999,
    ppid: 999_998,
};

fn assert_denied(v: &Verdict, needle: &str) {
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(
        v.message.contains(needle),
        "message {:?} should mention {needle:?}",
        v.message
    );
}

// ---- guardrails (fixture, nothing is ever really signalled) ----------------

#[test]
fn rejects_pid_zero_and_one() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let g = SignalGuard::new(fs_at(&tmp), OUTSIDER, &rec);
    assert_denied(&g.signal(0, 0, Signal::SigTerm), "pid");
    assert_denied(&g.signal(1, 1, Signal::SigKill), "pid");
    assert!(rec.sent().is_empty());
}

#[test]
fn rejects_own_and_parent_pid() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let me = SelfIdentity {
        pid: 6001,
        ppid: 5555,
    };
    let g = SignalGuard::new(fs_at(&tmp), me, &rec);
    assert_denied(&g.signal(6001, 130_000, Signal::SigTerm), "agent");
    assert_denied(&g.signal(5555, 120_000, Signal::SigTerm), "parent");
    assert!(rec.sent().is_empty());
}

#[test]
fn rejects_every_protected_daemon_name() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let g = SignalGuard::new(fs_at(&tmp), OUTSIDER, &rec);
    for (pid, start, name) in [
        (812, 940, "sshd"),
        (7001, 1120, "tailscaled"),
        (3000, 30_000, "systemd"),
        (3100, 31_000, "crabeye-agent"),
        (3200, 32_000, "crabeye-hub"),
        (3300, 33_000, "init"),
    ] {
        let v = g.signal(pid, start, Signal::SigTerm);
        assert_denied(&v, name);
        assert!(v.message.contains("protected"), "{v:?}");
    }
    assert!(rec.sent().is_empty());
}

#[test]
fn rejects_runtimes_bus_network_daemons_and_anything_in_a_protected_unit() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let g = SignalGuard::new(fs_at(&tmp), OUTSIDER, &rec);
    for pid in [3400, 3410, 3420, 3430, 3440, 3450, 3460, 3470, 3480] {
        let v = g.signal(pid, u64::from(pid) * 10, Signal::SigTerm);
        assert_denied(&v, "protected");
    }
    assert!(rec.sent().is_empty());
}

#[test]
fn collector_marks_the_same_processes_protected() {
    let tmp = extended_fixture();
    let mut c = ProcessCollector::new(fs_at(&tmp), OUTSIDER);
    let snap = c.snapshot();
    for pid in [3400, 3410, 3420, 3430, 3440, 3450, 3460, 3470, 3480] {
        let p = snap.processes.iter().find(|p| p.pid == pid).unwrap_or_else(|| panic!("pid {pid}"));
        assert!(p.protected, "{} (pid {pid}) must be protected", p.name);
    }
}

#[test]
fn rejects_mismatched_start_time_ticks() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let g = SignalGuard::new(fs_at(&tmp), OUTSIDER, &rec);
    let v = g.signal(6001, 129_999, Signal::SigTerm);
    assert_denied(&v, "start_time_ticks");
    assert!(rec.sent().is_empty());
}

#[test]
fn rejects_kernel_thread() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let g = SignalGuard::new(fs_at(&tmp), OUTSIDER, &rec);
    assert_denied(&g.signal(2, 2, Signal::SigKill), "kernel thread");
    assert!(rec.sent().is_empty());
}

#[test]
fn missing_process_fails_with_esrch() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let g = SignalGuard::new(fs_at(&tmp), OUTSIDER, &rec);
    let v = g.signal(424_242, 1, Signal::SigTerm);
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("ESRCH"), "{v:?}");
    assert!(rec.sent().is_empty());
}

#[test]
fn allowed_target_is_signalled_once() {
    let tmp = extended_fixture();
    let rec = Recorder::default();
    let g = SignalGuard::new(fs_at(&tmp), OUTSIDER, &rec);
    let v = g.signal(6001, 130_000, Signal::SigKill);
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert!(v.message.contains("SIGKILL"));
    assert_eq!(rec.sent(), vec![(6001, Signal::SigKill)]);
}

#[test]
fn eperm_is_denied_and_esrch_is_failed() {
    let tmp = extended_fixture();
    let eperm = Recorder {
        fail_with: Some(Errno::EPERM),
        ..Recorder::default()
    };
    let v = SignalGuard::new(fs_at(&tmp), OUTSIDER, &eperm).signal(6001, 130_000, Signal::SigTerm);
    assert_denied(&v, "EPERM");

    let esrch = Recorder {
        fail_with: Some(Errno::ESRCH),
        ..Recorder::default()
    };
    let v = SignalGuard::new(fs_at(&tmp), OUTSIDER, &esrch).signal(6001, 130_000, Signal::SigTerm);
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
}

#[test]
fn runner_wraps_verdict_into_action_result() {
    let tmp = extended_fixture();
    let rec: &'static Recorder = Box::leak(Box::default());
    let runner = ActionRunner::new(vec![Box::new(SignalGuard::new(fs_at(&tmp), OUTSIDER, rec))]);
    let req = ActionRequest::SignalProcess {
        pid: 812,
        start_time_ticks: 940,
        signal: Signal::SigTerm,
    };
    let before = now_ms();
    let res = runner.execute("act-1", &req);
    assert_eq!(res.action_id, "act-1");
    assert_eq!(res.status, ActionStatus::Denied);
    assert!(res.finished_at_ms >= before);

    let empty = ActionRunner::new(vec![]);
    let res = empty.execute("act-2", &req);
    assert_eq!(
        res.status,
        ActionStatus::Failed,
        "no handler -> failed, never silently ok"
    );
}

fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("fits")
}

// ---- real disposable child (live /proc, real kill(2), unprivileged) ---------

fn spawn_sleep() -> Child {
    Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep 60")
}

/// Wait until the child shows up in /proc with its final comm (after exec).
fn start_ticks_of(fs: &ProcFs, pid: u32) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(stat) = fs.read_stat(pid) {
            if stat.comm == "sleep" {
                return stat.start_time_ticks;
            }
        }
        assert!(Instant::now() < deadline, "child never exec'd sleep");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn real_child_is_terminated_with_sigterm() {
    let fs = ProcFs::host();
    let mut child = spawn_sleep();
    let pid = child.id();
    let ticks = start_ticks_of(&fs, pid);

    let guard = SignalGuard::new(fs, SelfIdentity::current(), NixSignalSender);
    let v = guard.signal(pid, ticks, Signal::SigTerm);
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");

    let status = child.wait().expect("reap child");
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(15), "child should die from SIGTERM");
}

#[test]
fn real_child_with_stale_start_ticks_is_left_alone() {
    let fs = ProcFs::host();
    let mut child = spawn_sleep();
    let pid = child.id();
    let ticks = start_ticks_of(&fs, pid);

    let guard = SignalGuard::new(fs, SelfIdentity::current(), NixSignalSender);
    let v = guard.signal(pid, ticks.wrapping_add(1), Signal::SigKill);
    assert_denied(&v, "start_time_ticks");
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "child must still be running"
    );

    child.kill().expect("cleanup");
    child.wait().expect("reap");
}
