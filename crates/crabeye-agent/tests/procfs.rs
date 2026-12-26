//! M2: fixture-driven and live (unprivileged) tests for the `/proc` collectors.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crabeye_agent::procfs::process::{
    is_kernel_thread, parse_cgroup, parse_cmdline, parse_stat, parse_status,
};
use crabeye_agent::procfs::sockets::{
    decode_ipv4_hex, decode_ipv6_hex, parse_net_table, parse_socket_link, FdScan,
};
use crabeye_agent::procfs::users::UserDb;
use crabeye_agent::procfs::vitals::{
    count_cpus, cpu_percent, first_tailscale_ip, parse_cpu_times, parse_loadavg, parse_meminfo,
    parse_os_release, parse_uptime, CpuTimes, VitalsSampler,
};
use crabeye_agent::procfs::{ProcFs, ProcessCollector, SelfIdentity};
use crabeye_proto::{CgroupOwner, Exposure, Proto, RiskTier, SeccompMode, SocketVisibility};

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/proc_sample")
}

fn fixture_fs() -> ProcFs {
    let root = fixture_root();
    ProcFs::new(root.join("proc"), root.join("etc"))
}

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(fixture_root().join(rel)).expect("fixture file")
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

/// An identity that matches no fixture process.
fn outsider() -> SelfIdentity {
    SelfIdentity {
        pid: 999_999,
        ppid: 999_998,
    }
}

fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

// ---- vitals -------------------------------------------------------------

#[test]
fn cpu_times_from_proc_stat() {
    let t = parse_cpu_times(&fixture("proc/stat")).expect("cpu line");
    // user nice system idle iowait irq softirq steal (guest excluded)
    assert_eq!(t.total, 4705 + 356 + 584 + 3_699_176 + 23_060 + 277);
    assert_eq!(t.idle, 3_699_176 + 23_060);
    assert_eq!(count_cpus(&fixture("proc/stat")), 2);
}

#[test]
fn cpu_percent_two_samples() {
    let a = CpuTimes {
        total: 1000,
        idle: 800,
    };
    let b = CpuTimes {
        total: 1200,
        idle: 900,
    };
    assert!((cpu_percent(a, b) - 50.0).abs() < 0.001);
}

#[test]
fn cpu_percent_zero_delta_is_zero_not_nan() {
    let a = CpuTimes {
        total: 1000,
        idle: 800,
    };
    let p = cpu_percent(a, a);
    assert_eq!(p, 0.0);
    // Counter going backwards (e.g. hotplug) must not underflow or exceed 100.
    let back = cpu_percent(
        CpuTimes {
            total: 2000,
            idle: 100,
        },
        a,
    );
    assert!(back.is_finite() && (0.0..=100.0).contains(&back));
}

#[test]
fn cpu_times_rejects_garbage() {
    assert!(parse_cpu_times("intr 1 2 3\n").is_err());
    assert!(parse_cpu_times("cpu  x y z\n").is_err());
}

#[test]
fn meminfo_parsing() {
    let m = parse_meminfo(&fixture("proc/meminfo")).expect("meminfo");
    assert_eq!(m.total_bytes, 16_303_428 * 1024);
    assert_eq!(m.available_bytes, 12_419_764 * 1024);
    assert_eq!(m.swap_total_bytes, 8_388_604 * 1024);
    assert_eq!(m.swap_free_bytes, 8_126_460 * 1024);
}

#[test]
fn meminfo_without_memavailable_falls_back() {
    let m = parse_meminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 250 kB\n")
        .expect("meminfo");
    assert_eq!(m.available_bytes, 400 * 1024);
    assert_eq!(m.swap_total_bytes, 0);
}

#[test]
fn loadavg_and_uptime() {
    let (a, b, c) = parse_loadavg(&fixture("proc/loadavg")).expect("loadavg");
    assert!((a - 0.42).abs() < 1e-6 && (b - 0.38).abs() < 1e-6 && (c - 0.31).abs() < 1e-6);
    assert_eq!(
        parse_uptime(&fixture("proc/uptime")).expect("uptime"),
        781_234
    );
    assert!(parse_loadavg("nope").is_err());
    assert!(parse_uptime("").is_err());
}

#[test]
fn os_release_omarchy_and_ubuntu() {
    assert_eq!(
        parse_os_release(&fixture("etc/os-release")).as_deref(),
        Some("Omarchy Linux")
    );
    assert_eq!(
        parse_os_release(&fixture("etc/os-release.ubuntu")).as_deref(),
        Some("Ubuntu 24.04.1 LTS")
    );
    assert_eq!(parse_os_release("NAME=Debian\n").as_deref(), Some("Debian"));
    assert_eq!(parse_os_release(""), None);
}

#[test]
fn tailscale_ip_detection() {
    let addrs = [
        ip("127.0.0.1"),
        ip("192.168.1.5"),
        ip("100.85.184.35"),
        ip("100.64.0.9"),
    ];
    assert_eq!(first_tailscale_ip(addrs), Some(ip("100.85.184.35")));
    assert_eq!(first_tailscale_ip([ip("10.0.0.1")]), None);
}

#[test]
fn host_info_from_fixture() {
    let info = fixture_fs().host_info();
    assert_eq!(info.hostname, "agent-hub");
    assert_eq!(info.os_name, "Omarchy Linux");
    assert_eq!(info.kernel, "7.2.5-3-omarchy");
    assert_eq!(info.cpu_count, 2);
    assert!(!info.arch.is_empty());
}

#[test]
fn vitals_sampler_from_fixture() {
    let mut s = VitalsSampler::new(fixture_fs());
    let v = s.sample(1).expect("first sample");
    // First sample has no previous reading: CPU is 0, never NaN.
    assert_eq!(v.cpu_pct, 0.0);
    assert_eq!(v.mem_total_bytes, 16_303_428 * 1024);
    assert_eq!(v.mem_used_bytes, (16_303_428 - 12_419_764) * 1024);
    assert_eq!(v.swap_used_bytes, (8_388_604 - 8_126_460) * 1024);
    assert_eq!(v.uptime_secs, 781_234);
    let v2 = s.sample(2).expect("second sample");
    assert_eq!(v2.cpu_pct, 0.0, "identical fixture readings -> zero delta");
}

// ---- process ------------------------------------------------------------

#[test]
fn stat_with_spaces_in_comm() {
    let s = parse_stat(&fixture("proc/5555/stat")).expect("stat");
    assert_eq!(s.pid, 5555);
    assert_eq!(s.comm, "Web Content");
    assert_eq!(s.state, 'S');
    assert_eq!(s.ppid, 5000);
    assert_eq!(s.num_threads, 24);
    assert_eq!(s.start_time_ticks, 120_000);
}

#[test]
fn stat_with_nested_parentheses() {
    let s = parse_stat(&fixture("proc/6001/stat")).expect("stat");
    assert_eq!(s.comm, "foo (bar)");
    assert_eq!(s.ppid, 1);
    assert_eq!(s.start_time_ticks, 130_000);
    assert_eq!(s.utime, 101);
    assert_eq!(s.stime, 20);
    assert_eq!(s.rss_pages, 2304);
}

#[test]
fn stat_rejects_truncated_input() {
    assert!(parse_stat("123 (x) S 1").is_err());
    assert!(parse_stat("garbage").is_err());
    assert!(parse_stat("").is_err());
}

#[test]
fn status_fields() {
    let s = parse_status(&fixture("proc/2310/status")).expect("status");
    assert_eq!((s.ruid, s.euid, s.rgid, s.egid), (997, 997, 997, 997));
    assert_eq!(s.cap_eff, 1 << 10);
    assert_eq!(s.cap_prm, 1 << 10);
    assert!(s.no_new_privs);
    assert_eq!(s.seccomp, SeccompMode::Filter);
    assert!(s.has_vm_size);

    let root = parse_status(&fixture("proc/1/status")).expect("status");
    assert_eq!(root.euid, 0);
    assert_eq!(root.cap_eff, 0x0000_01ff_ffff_ffff);
    assert_eq!(root.seccomp, SeccompMode::Disabled);
    assert!(!root.no_new_privs);
}

#[test]
fn status_missing_seccomp_is_unknown() {
    let s = parse_status("Uid:\t1\t2\t3\t4\nGid:\t5\t6\t7\t8\nCapEff:\t0\nCapPrm:\t0\n")
        .expect("status");
    assert_eq!((s.ruid, s.euid, s.rgid, s.egid), (1, 2, 5, 6));
    assert_eq!(s.seccomp, SeccompMode::Unknown);
    assert!(!s.has_vm_size);
    assert!(parse_status("Name:\tx\n").is_err(), "no Uid line");
}

#[test]
fn kernel_thread_detection() {
    let fs = fixture_fs();
    let k = parse_status(&fixture("proc/2/status")).expect("status");
    let kcmd = fs.read_cmdline(2).expect("cmdline");
    assert!(kcmd.is_empty());
    assert!(is_kernel_thread(&kcmd, &k));

    let u = parse_status(&fixture("proc/812/status")).expect("status");
    let ucmd = fs.read_cmdline(812).expect("cmdline");
    assert!(!is_kernel_thread(&ucmd, &u));
}

#[test]
fn cmdline_splitting() {
    assert_eq!(
        parse_cmdline(b"/usr/bin/caddy\0run\0--config\0x\0"),
        vec!["/usr/bin/caddy", "run", "--config", "x"]
    );
    assert_eq!(parse_cmdline(b""), Vec::<String>::new());
    assert_eq!(parse_cmdline(b"single-no-nul"), vec!["single-no-nul"]);
}

#[test]
fn cgroup_owners() {
    assert_eq!(
        parse_cgroup("0::/system.slice/sshd.service\n"),
        CgroupOwner::Systemd("sshd.service".into())
    );
    assert_eq!(
        parse_cgroup("0::/init.scope\n"),
        CgroupOwner::Systemd("init.scope".into())
    );
    assert_eq!(
        parse_cgroup(&fixture("proc/4102/cgroup")),
        CgroupOwner::Docker(
            "c4a91f8b2d3e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4".into()
        )
    );
    assert_eq!(
        parse_cgroup("12:pids:/docker/abc123\n0::/docker/abc123\n"),
        CgroupOwner::Docker("abc123".into())
    );
    assert_eq!(
        parse_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"),
        CgroupOwner::UserSession
    );
    assert_eq!(
        parse_cgroup("0::/system.slice/nginx.service/worker\n"),
        CgroupOwner::Systemd("nginx.service".into())
    );
    assert_eq!(parse_cgroup("0::/\n"), CgroupOwner::Other("/".into()));
    assert_eq!(parse_cgroup(""), CgroupOwner::Other(String::new()));
}

#[test]
fn list_pids_ignores_non_numeric_entries() {
    let mut pids = fixture_fs().list_pids();
    pids.sort_unstable();
    assert_eq!(pids, vec![1, 2, 812, 2310, 4102, 5555, 6001, 7001]);
}

// ---- users --------------------------------------------------------------

#[test]
fn user_and_group_resolution() {
    let db = UserDb::load(&fixture_fs());
    assert_eq!(db.user_name(0), "root");
    assert_eq!(db.user_name(997), "caddy");
    assert_eq!(db.user_name(4242), "4242");
    assert_eq!(db.group_name(999), "postgres");
    assert_eq!(db.group_name(31337), "31337");
    let tiny = UserDb::parse("a:x:notnum:1::/:/bin/sh\nb:x:5:5::/:/bin/sh\n", "");
    assert_eq!(tiny.user_name(5), "b");
}

// ---- sockets ------------------------------------------------------------

#[test]
fn hex_address_decoding() {
    assert_eq!(decode_ipv4_hex("0100007F").expect("v4"), ip("127.0.0.1"));
    assert_eq!(decode_ipv4_hex("00000000").expect("v4"), ip("0.0.0.0"));
    assert_eq!(
        decode_ipv4_hex("23B85564").expect("v4"),
        ip("100.85.184.35")
    );
    assert_eq!(
        decode_ipv6_hex("00000000000000000000000001000000").expect("v6"),
        ip("::1")
    );
    assert_eq!(
        decode_ipv6_hex("00000000000000000000000000000000").expect("v6"),
        ip("::")
    );
    assert_eq!(
        decode_ipv6_hex("0000000000000000FFFF00000100007F").expect("v6"),
        ip("::ffff:127.0.0.1")
    );
    assert!(decode_ipv4_hex("XYZ").is_err());
    assert!(decode_ipv6_hex("0011").is_err());
}

#[test]
fn tcp_tables_keep_only_listeners() {
    let v4 = parse_net_table(&fixture("proc/net/tcp"), Proto::Tcp, false);
    let mut got: Vec<(u64, String, u16)> = v4
        .iter()
        .map(|e| (e.inode, e.ip.to_string(), e.port))
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            (11111, "0.0.0.0".into(), 22),
            (22221, "0.0.0.0".into(), 443),
            (22222, "127.0.0.1".into(), 2019),
            (33331, "127.0.0.1".into(), 5432),
        ]
    );
    let v6 = parse_net_table(&fixture("proc/net/tcp6"), Proto::Tcp, true);
    assert!(v6
        .iter()
        .any(|e| e.inode == 11112 && e.ip == ip("::") && e.port == 22));
    assert!(v6
        .iter()
        .any(|e| e.inode == 55555 && e.ip == ip("::1") && e.port == 631));
    let udp = parse_net_table(&fixture("proc/net/udp"), Proto::Udp, false);
    assert_eq!(udp.len(), 1);
    assert_eq!(
        (udp[0].ip, udp[0].port, udp[0].proto),
        (ip("100.85.184.35"), 41641, Proto::Udp)
    );
    // Garbage rows are skipped, never panic.
    assert!(parse_net_table("header\n  0: zz:zz 00:00 0A\n", Proto::Tcp, false).is_empty());
}

#[test]
fn socket_link_parsing() {
    assert_eq!(parse_socket_link("socket:[11111]"), Some(11111));
    assert_eq!(parse_socket_link("pipe:[5000]"), None);
    assert_eq!(parse_socket_link("/dev/null"), None);
    assert_eq!(parse_socket_link("socket:[]"), None);
}

#[test]
fn fd_inode_join() {
    let fs = fixture_fs();
    match fs.socket_inodes(812) {
        FdScan::Inodes(mut v) => {
            v.sort_unstable();
            assert_eq!(v, vec![11111, 11112]);
        }
        FdScan::Restricted => panic!("fixture fd dir is readable"),
    }
    let ports = fs.listening_sockets();
    assert_eq!(ports.get(&11111).map(|p| p.port), Some(22));
    assert_eq!(
        ports.get(&11111).map(|p| p.exposure),
        Some(Exposure::Public)
    );
    assert_eq!(
        ports.get(&44441).map(|p| p.exposure),
        Some(Exposure::Tailscale)
    );
}

// ---- collector ----------------------------------------------------------

#[test]
fn snapshot_from_fixture() {
    let mut c = ProcessCollector::new(fixture_fs(), outsider());
    let snap = c.snapshot();
    assert_eq!(snap.socket_visibility, SocketVisibility::Full);
    let by_pid = |pid: u32| {
        snap.processes
            .iter()
            .find(|p| p.pid == pid)
            .unwrap_or_else(|| panic!("pid {pid} missing"))
    };
    // Kernel threads are not part of the snapshot.
    assert!(snap.processes.iter().all(|p| p.pid != 2));
    assert_eq!(snap.processes.len(), 7);

    let sshd = by_pid(812);
    assert_eq!(sshd.user, "root");
    assert_eq!(sshd.risk_tier, RiskTier::PublicRoot);
    assert!(sshd.protected);
    assert_eq!(
        sshd.cgroup_owner,
        CgroupOwner::Systemd("sshd.service".into())
    );
    let mut sshd_ports: Vec<String> = sshd
        .listening_ports
        .iter()
        .map(|p| format!("{}:{}", p.bind_addr, p.port))
        .collect();
    sshd_ports.sort();
    assert_eq!(sshd_ports, vec!["0.0.0.0:22", ":::22"]);
    assert_eq!(sshd.cap_eff.len(), 41);

    let caddy = by_pid(2310);
    assert_eq!(caddy.user, "caddy");
    assert_eq!(caddy.risk_tier, RiskTier::PublicNonRoot);
    assert_eq!(caddy.cap_eff, vec!["CAP_NET_BIND_SERVICE"]);
    assert!(!caddy.protected);
    assert_eq!(
        caddy.cmdline.first().map(String::as_str),
        Some("/usr/bin/caddy")
    );

    let pg = by_pid(4102);
    assert_eq!(pg.risk_tier, RiskTier::Sandboxed);
    assert!(matches!(pg.cgroup_owner, CgroupOwner::Docker(_)));
    assert_eq!(
        pg.listening_ports.first().map(|p| p.exposure),
        Some(Exposure::Loopback)
    );

    let ts = by_pid(7001);
    assert_eq!(ts.risk_tier, RiskTier::Root);
    assert!(ts.protected);
    assert_eq!(
        ts.listening_ports.first().map(|p| (p.proto, p.exposure)),
        Some((Proto::Udp, Exposure::Tailscale))
    );

    assert!(by_pid(1).protected, "pid 1 is always protected");
    assert_eq!(by_pid(5555).name, "Web Content");
    assert_eq!(by_pid(6001).name, "foo (bar)");
    assert_eq!(by_pid(6001).risk_tier, RiskTier::Standard);
    assert_eq!(by_pid(5555).start_time_ticks, 120_000);
    assert_eq!(by_pid(5555).rss_bytes % 4096, 0);
}

#[test]
fn snapshot_marks_agent_and_parent_protected() {
    let me = SelfIdentity {
        pid: 6001,
        ppid: 5555,
    };
    let snap = ProcessCollector::new(fixture_fs(), me).snapshot();
    for pid in [6001, 5555] {
        let p = snap
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .expect("present");
        assert!(p.protected, "pid {pid} should be protected");
    }
}

/// Copy the fixture tree so permissions can be changed without touching the repo.
fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let ty = entry.file_type().expect("type");
        let to = dst.join(entry.file_name());
        if ty.is_symlink() {
            let target = std::fs::read_link(entry.path()).expect("readlink");
            std::os::unix::fs::symlink(target, &to).expect("symlink");
        } else if ty.is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy");
        }
    }
}

#[test]
fn eacces_on_fd_dir_degrades_to_restricted() {
    if is_root() {
        eprintln!("skipped: root bypasses directory permissions; agent tests are meant to run unprivileged");
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    copy_tree(&fixture_root(), tmp.path());
    let fd_dir = tmp.path().join("proc/812/fd");
    std::fs::set_permissions(&fd_dir, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("chmod");

    let fs = ProcFs::new(tmp.path().join("proc"), tmp.path().join("etc"));
    assert_eq!(fs.socket_inodes(812), FdScan::Restricted);
    let snap = ProcessCollector::new(fs, outsider()).snapshot();
    assert_eq!(snap.socket_visibility, SocketVisibility::Restricted);
    let sshd = snap
        .processes
        .iter()
        .find(|p| p.pid == 812)
        .expect("sshd still listed");
    assert_eq!(sshd.socket_visibility, SocketVisibility::Restricted);
    assert!(sshd.listening_ports.is_empty());
    assert_eq!(
        sshd.risk_tier,
        RiskTier::Root,
        "caps/uid still classify without ports"
    );
    // Other processes keep full visibility.
    let caddy = snap
        .processes
        .iter()
        .find(|p| p.pid == 2310)
        .expect("caddy");
    assert_eq!(caddy.socket_visibility, SocketVisibility::Full);

    std::fs::set_permissions(&fd_dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("restore");
}

#[test]
fn vanished_process_is_skipped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    copy_tree(&fixture_root(), tmp.path());
    // A pid directory with no stat file behaves like a process that exited mid-scan.
    std::fs::remove_file(tmp.path().join("proc/6001/stat")).expect("rm");
    let fs = ProcFs::new(tmp.path().join("proc"), tmp.path().join("etc"));
    let snap = ProcessCollector::new(fs, outsider()).snapshot();
    assert!(snap.processes.iter().all(|p| p.pid != 6001));
    assert_eq!(snap.processes.len(), 6);
}

// ---- live host (unprivileged) -------------------------------------------

#[test]
fn live_host_reads_own_process_unprivileged() {
    let fs = ProcFs::host();
    let me = std::process::id();
    let stat = fs.read_stat(me).expect("own stat");
    assert_eq!(stat.pid, me);
    assert!(stat.start_time_ticks > 0);
    let status = fs.read_status(me).expect("own status");
    assert_eq!(status.euid, nix::unistd::geteuid().as_raw());

    let snap = ProcessCollector::new(fs.clone(), SelfIdentity::current()).snapshot();
    let mine = snap
        .processes
        .iter()
        .find(|p| p.pid == me)
        .expect("own pid in snapshot");
    assert!(mine.protected, "the agent never offers itself as a target");
    assert_eq!(mine.start_time_ticks, stat.start_time_ticks);

    let root_procs = snap.processes.iter().any(|p| p.euid == 0);
    if !is_root() && root_procs {
        assert_eq!(snap.socket_visibility, SocketVisibility::Restricted);
    }

    let info = fs.host_info();
    assert!(!info.kernel.is_empty());
    assert!(info.cpu_count >= 1);
    let v = VitalsSampler::new(fs).sample(0).expect("live vitals");
    assert!(v.mem_total_bytes > 0);
    assert!(v.mem_used_bytes <= v.mem_total_bytes);
}
