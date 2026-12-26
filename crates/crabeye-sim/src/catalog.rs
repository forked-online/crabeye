//! What the simulated VPS runs: systemd units and Docker containers.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SimScope {
    System,
    /// The user manager of the uid the simulator runs as.
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitKind {
    Service,
    Oneshot,
    Timer,
    Socket,
    /// Graph-only units (never listed by the agent, refused by its guardrail):
    /// they exist so the guard's `LoadUnit` and dependency reads see a real shape.
    Target,
    Slice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Initial {
    Running,
    Inactive,
    Failed,
    /// A timer waiting for its next elapse.
    Waiting,
    Listening,
}

/// The idle helper process standing in for a daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSpec {
    /// `/proc/<pid>/comm` (at most 15 bytes).
    pub comm: &'static str,
    /// `argv[0]`, what the Processes tab shows as the command line.
    pub argv0: &'static str,
}

/// One log line template; `{n}` is a counter and `{ip}`, `{path}`, `{user}`
/// rotate through small lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogTemplate {
    /// syslog priority (0 emerg .. 7 debug). For containers, `<= 3` is stderr.
    pub priority: u8,
    pub text: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSpec {
    pub scope: SimScope,
    pub name: &'static str,
    pub description: &'static str,
    pub kind: UnitKind,
    pub initial: Initial,
    pub unit_file_state: &'static str,
    pub process: Option<ProcessSpec>,
    /// MainPID is the showcase agent's PID (from `agent.pid`), not a helper.
    pub main_pid_from_agent: bool,
    /// Every start fails (a oneshot that keeps failing).
    pub start_fails: bool,
    pub log_identifier: &'static str,
    pub chatter: &'static [LogTemplate],
    pub chatter_every_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortSpec {
    pub private: u16,
    pub public: Option<u16>,
    pub ip: Option<&'static str>,
    pub proto: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ContainerSpec {
    pub name: &'static str,
    pub image: &'static str,
    pub project: Option<&'static str>,
    pub service: Option<&'static str>,
    /// Extra labels besides the Compose ones.
    pub labels: &'static [(&'static str, &'static str)],
    pub ports: &'static [PortSpec],
    pub initial_running: bool,
    pub exit_code: i64,
    pub health: Option<&'static str>,
    pub process: ProcessSpec,
    pub chatter: &'static [LogTemplate],
    pub chatter_every_ms: u64,
    pub cpu_pct: f64,
    pub mem_mb: u64,
    pub pids: u32,
    /// Phase 4: the writable layer (`SizeRw`, `/system/df`).
    pub size_rw_mb: u64,
}

impl ContainerSpec {
    /// Every label, Compose ones included.
    pub fn labels_map(&self) -> HashMap<String, String> {
        let mut m: HashMap<String, String> = self
            .labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        if let Some(p) = self.project {
            m.insert(crabeye_proto::COMPOSE_PROJECT_LABEL.into(), p.into());
            m.insert("com.docker.compose.oneoff".into(), "False".into());
            if let Some(s) = self.service {
                m.insert(crabeye_proto::COMPOSE_SERVICE_LABEL.into(), s.into());
            }
            m.insert(
                "com.docker.compose.project.working_dir".into(),
                format!("/srv/{p}"),
            );
        }
        m
    }
}

const fn t(priority: u8, text: &'static str) -> LogTemplate {
    LogTemplate { priority, text }
}

const fn proc(comm: &'static str, argv0: &'static str) -> Option<ProcessSpec> {
    Some(ProcessSpec { comm, argv0 })
}

const NGINX_LOG: &[LogTemplate] = &[
    t(
        6,
        "{ip} - - \"GET {path} HTTP/2.0\" 200 5123 \"-\" \"Mozilla/5.0\"",
    ),
    t(
        6,
        "{ip} - - \"GET /static/app.{n}.css HTTP/2.0\" 304 0 \"https://blog.example.com/\"",
    ),
    t(
        6,
        "{ip} - - \"POST /api/comments HTTP/2.0\" 201 87 \"-\" \"curl/8.5.0\"",
    ),
    t(
        4,
        "{ip} - - \"GET /wp-login.php HTTP/1.1\" 404 153 \"-\" \"python-requests/2.31\"",
    ),
    t(
        6,
        "{ip} - - \"GET /feed.xml HTTP/2.0\" 200 18210 \"-\" \"Feedly/1.0\"",
    ),
];

const POSTGRES_LOG: &[LogTemplate] = &[
    t(6, "LOG:  checkpoint starting: time"),
    t(6, "LOG:  checkpoint complete: wrote {n} buffers (0.4%); 0 WAL file(s) added, 0 removed, 1 recycled"),
    t(6, "LOG:  connection authorized: user=blog database=blog application_name=psql"),
    t(4, "WARNING:  there is no transaction in progress"),
    t(6, "LOG:  automatic vacuum of table \"blog.public.comments\": index scans: 1"),
];

const REDIS_LOG: &[LogTemplate] = &[
    t(6, "1 changes in 3600 seconds. Saving..."),
    t(6, "Background saving started by pid {n}"),
    t(6, "DB saved on disk"),
    t(6, "Background saving terminated with success"),
];

const SSHD_LOG: &[LogTemplate] = &[
    t(
        6,
        "Accepted publickey for deploy from 100.101.7.12 port 5{n} ssh2: ED25519 SHA256:q1x",
    ),
    t(
        6,
        "pam_unix(sshd:session): session opened for user deploy(uid=1000) by (uid=0)",
    ),
    t(5, "Invalid user admin from {ip} port 4{n}"),
    t(
        5,
        "Connection closed by invalid user admin {ip} port 4{n} [preauth]",
    ),
    t(6, "pam_unix(sshd:session): session closed for user deploy"),
];

const TAILSCALED_LOG: &[LogTemplate] = &[
    t(6, "magicsock: derp-1 connected; connGen=1"),
    t(
        6,
        "wgengine: Reconfig: configuring userspace WireGuard config (with 4/9 peers)",
    ),
    t(6, "netmap: self: [vps-showcase] 100.88.12.34; peers: 8"),
    t(6, "control: mapRoutine: got netmap"),
];

const AGENT_LOG: &[LogTemplate] = &[
    t(
        6,
        "INFO crabeye_agent::ws_client: hub session up; streaming vitals every 2s",
    ),
    t(
        6,
        "INFO crabeye_agent::ws_client: stream topic SystemdUnits enabled",
    ),
];

const DOCKERD_LOG: &[LogTemplate] = &[
    t(
        6,
        "level=info msg=\"Container health status changed\" container=blog-web-1 status=healthy",
    ),
    t(6, "level=info msg=\"API listen on /run/docker.sock\""),
    t(
        6,
        "level=info msg=\"ignoring event\" module=libcontainerd namespace=moby topic=/tasks/delete",
    ),
];

const CONTAINERD_LOG: &[LogTemplate] = &[
    t(
        6,
        "level=info msg=\"loading plugin io.containerd.event.v1.publisher\"",
    ),
    t(
        6,
        "level=info msg=\"shim disconnected\" id={n} namespace=moby",
    ),
];

const JOURNALD_LOG: &[LogTemplate] = &[t(
    6,
    "Data hash table of /var/log/journal/system.journal has a fill level at 75.0%, suggesting rotation.",
)];

const CERTBOT_LOG: &[LogTemplate] = &[
    t(6, "Saving debug log to /var/log/letsencrypt/letsencrypt.log"),
    t(6, "Renewing an existing certificate for blog.example.com"),
    t(3, "Challenge failed for domain blog.example.com"),
    t(3, "http-01 challenge for blog.example.com: Timeout during connect (likely firewall problem)"),
    t(3, "Some challenges have failed. Ask for help or search for solutions at https://community.letsencrypt.org"),
];

const SYNCTHING_LOG: &[LogTemplate] = &[
    t(6, "INFO: Completed initial scan of sendreceive folder \"notes\" (notes-{n})"),
    t(6, "INFO: Established secure connection to LAPTOP at 100.101.7.12:22000-100.88.12.34:22000/quic"),
    t(6, "INFO: Device LAPTOP client is \"syncthing v1.28.1\""),
];

const NO_LOG: &[LogTemplate] = &[];

pub fn units() -> Vec<UnitSpec> {
    use Initial::*;
    use SimScope::*;
    use UnitKind::*;
    let u = |scope,
             name,
             description,
             kind,
             initial,
             unit_file_state,
             process,
             log_identifier,
             chatter: &'static [LogTemplate],
             chatter_every_ms| UnitSpec {
        scope,
        name,
        description,
        kind,
        initial,
        unit_file_state,
        process,
        main_pid_from_agent: false,
        start_fails: false,
        log_identifier,
        chatter,
        chatter_every_ms,
    };
    vec![
        u(
            System,
            "nginx.service",
            "A high performance web server and a reverse proxy server",
            Service,
            Running,
            "enabled",
            proc(
                "nginx",
                "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;",
            ),
            "nginx",
            NGINX_LOG,
            2_500,
        ),
        u(
            System,
            "postgresql.service",
            "PostgreSQL 16 database server",
            Service,
            Running,
            "enabled",
            proc(
                "postgres",
                "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main",
            ),
            "postgres",
            POSTGRES_LOG,
            12_000,
        ),
        u(
            System,
            "redis-server.service",
            "Advanced key-value store",
            Service,
            Running,
            "enabled",
            proc("redis-server", "/usr/bin/redis-server 127.0.0.1:6379"),
            "redis-server",
            REDIS_LOG,
            15_000,
        ),
        u(
            System,
            "sshd.service",
            "OpenBSD Secure Shell server",
            Service,
            Running,
            "enabled",
            proc(
                "sshd",
                "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
            ),
            "sshd",
            SSHD_LOG,
            9_000,
        ),
        u(
            System,
            "tailscaled.service",
            "Tailscale node agent",
            Service,
            Running,
            "enabled",
            proc(
                "tailscaled",
                "/usr/sbin/tailscaled --state=/var/lib/tailscale/tailscaled.state",
            ),
            "tailscaled",
            TAILSCALED_LOG,
            20_000,
        ),
        UnitSpec {
            main_pid_from_agent: true,
            ..u(
                System,
                "crabeye-agent.service",
                "Crabeye least-privilege node agent",
                Service,
                Running,
                "enabled",
                None,
                "crabeye-agent",
                AGENT_LOG,
                30_000,
            )
        },
        u(
            System,
            "docker.service",
            "Docker Application Container Engine",
            Service,
            Running,
            "enabled",
            proc(
                "dockerd",
                "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
            ),
            "dockerd",
            DOCKERD_LOG,
            18_000,
        ),
        u(
            System,
            "containerd.service",
            "containerd container runtime",
            Service,
            Running,
            "enabled",
            proc("containerd", "/usr/bin/containerd"),
            "containerd",
            CONTAINERD_LOG,
            25_000,
        ),
        u(
            System,
            "systemd-journald.service",
            "Journal Service",
            Service,
            Running,
            "static",
            proc("systemd-journal", "/usr/lib/systemd/systemd-journald"),
            "systemd-journald",
            JOURNALD_LOG,
            60_000,
        ),
        UnitSpec {
            start_fails: true,
            ..u(
                System,
                "certbot.service",
                "Certbot renewal",
                Oneshot,
                Failed,
                "static",
                None,
                "certbot",
                CERTBOT_LOG,
                0,
            )
        },
        u(
            System,
            "certbot.timer",
            "Run certbot twice daily",
            Timer,
            Waiting,
            "enabled",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "apache2.service",
            "The Apache HTTP Server",
            Service,
            Inactive,
            "disabled",
            proc("apache2", "/usr/sbin/apache2 -k start"),
            "apache2",
            NO_LOG,
            0,
        ),
        u(
            System,
            "logrotate.timer",
            "Daily rotation of log files",
            Timer,
            Waiting,
            "enabled",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "docker.socket",
            "Docker Socket for the API",
            Socket,
            Listening,
            "enabled",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "systemd-resolved.service",
            "Network Name Resolution",
            Service,
            Running,
            "enabled",
            proc("systemd-resolve", "/usr/lib/systemd/systemd-resolved"),
            "systemd-resolved",
            NO_LOG,
            0,
        ),
        u(
            System,
            "system.slice",
            "System Slice",
            Slice,
            Running,
            "static",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "poweroff.target",
            "System Power Off",
            Target,
            Inactive,
            "static",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "shutdown.target",
            "System Shutdown",
            Target,
            Inactive,
            "static",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "systemd-poweroff.service",
            "System Power Off",
            Service,
            Inactive,
            "static",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "systemd-reboot.service",
            "System Reboot",
            Service,
            Inactive,
            "static",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            System,
            "systemd-halt.service",
            "System Halt",
            Service,
            Inactive,
            "static",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
        u(
            User,
            "syncthing.service",
            "Syncthing - Open Source Continuous File Synchronization",
            Service,
            Running,
            "enabled",
            proc(
                "syncthing",
                "/usr/bin/syncthing serve --no-browser --no-restart",
            ),
            "syncthing",
            SYNCTHING_LOG,
            10_000,
        ),
        u(
            User,
            "restic-backup.service",
            "Nightly restic backup of ~/notes",
            Oneshot,
            Inactive,
            "static",
            None,
            "restic",
            NO_LOG,
            0,
        ),
        u(
            User,
            "restic-backup.timer",
            "Nightly restic backup",
            Timer,
            Waiting,
            "enabled",
            None,
            "systemd",
            NO_LOG,
            0,
        ),
    ]
}

/// The services behind the power targets. Real systemd keeps them loaded
/// (inactive) with `DefaultDependencies=no` and `Requires=shutdown.target`, so
/// `shutdown.target` is `RequiredBy=` them (R4-M2: every default-dependency
/// service `Conflicts=shutdown.target`, so a start's stop walk reaches them).
pub const POWER_SERVICES: &[&str] = &[
    "systemd-poweroff.service",
    "systemd-reboot.service",
    "systemd-halt.service",
];

/// True when the simulated Manager lists the unit (`ListUnits*`). Targets,
/// the slice and the power services are graph-only: they answer `LoadUnit`
/// and `GetAll` so the agent's guard sees the real shape, but stay out of the
/// showcase's Services tab. (Real systemd lists loaded inactive units too; the
/// agent refuses every verb on them by name.)
pub fn is_listed(spec: &UnitSpec) -> bool {
    !matches!(spec.kind, UnitKind::Target | UnitKind::Slice)
        && !(spec.scope == SimScope::System && POWER_SERVICES.contains(&spec.name))
}

/// systemd aliases (`Names` beyond the `Id`), like the `Alias=` the real
/// units install. `LoadUnit` of an alias resolves to the unit.
pub const UNIT_ALIASES: &[(SimScope, &str, &str)] = &[(
    SimScope::System,
    "systemd-resolved.service",
    "dbus-org.freedesktop.resolve1.service",
)];

/// The dependency properties the agent's guard reads, for one unit, shaped
/// like systemd's default dependencies: every system service and oneshot
/// `Requires=system.slice` and `Conflicts=shutdown.target`, so `system.slice`
/// is `RequiredBy=` all of them; `poweroff.target` `Requires=` the service
/// that powers the machine off; `docker.service` `Requires=docker.socket` and
/// `Wants=containerd.service` like the packaged unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitGraph {
    pub names: Vec<String>,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub required_by: Vec<String>,
    pub wants: Vec<String>,
    pub wanted_by: Vec<String>,
}

pub fn unit_graph(all: &[UnitSpec], scope: SimScope, name: &str) -> UnitGraph {
    let mut g = UnitGraph {
        names: std::iter::once(name.to_string())
            .chain(
                UNIT_ALIASES
                    .iter()
                    .filter(|(s, n, _)| *s == scope && *n == name)
                    .map(|(_, _, alias)| alias.to_string()),
            )
            .collect(),
        ..UnitGraph::default()
    };
    let Some(spec) = all.iter().find(|u| u.scope == scope && u.name == name) else {
        return g;
    };
    let sliced = |u: &UnitSpec| {
        u.scope == SimScope::System
            && matches!(u.kind, UnitKind::Service | UnitKind::Oneshot)
            && !POWER_SERVICES.contains(&u.name)
    };
    if sliced(spec) {
        g.requires.push("system.slice".into());
        g.conflicts.push("shutdown.target".into());
    }
    if scope == SimScope::System && name == "system.slice" {
        g.required_by = all
            .iter()
            .filter(|u| sliced(u))
            .map(|u| u.name.to_string())
            .collect();
    }
    if scope == SimScope::System && name == "poweroff.target" {
        g.requires.push("systemd-poweroff.service".into());
    }
    if scope == SimScope::System && name == "shutdown.target" {
        g.required_by = POWER_SERVICES.iter().map(|s| s.to_string()).collect();
    }
    if scope == SimScope::System && POWER_SERVICES.contains(&name) {
        g.requires.push("shutdown.target".into());
    }
    // The packaged docker.service: Requires=docker.socket (a socket stop
    // cascades to the daemon) and Wants=containerd.service.
    if scope == SimScope::System {
        match name {
            "docker.service" => {
                g.requires.push("docker.socket".into());
                g.wants.push("containerd.service".into());
            }
            "docker.socket" => g.required_by.push("docker.service".into()),
            "containerd.service" => g.wanted_by.push("docker.service".into()),
            _ => {}
        }
    }
    g
}

const WEB_LOG: &[LogTemplate] = &[
    t(6, "{ip} - - \"GET {path} HTTP/1.1\" 200 4821 \"-\" \"Mozilla/5.0\""),
    t(6, "{ip} - - \"GET /healthz HTTP/1.1\" 200 2 \"-\" \"Docker-Healthcheck\""),
    t(3, "[error] 29#29: *{n} open() \"/usr/share/nginx/html/favicon.ico\" failed (2: No such file or directory)"),
];
const DB_LOG: &[LogTemplate] = &[
    t(6, "LOG:  checkpoint starting: time"),
    t(6, "LOG:  checkpoint complete: wrote {n} buffers (0.1%)"),
    t(
        3,
        "ERROR:  duplicate key value violates unique constraint \"posts_slug_key\"",
    ),
];
const CACHE_LOG: &[LogTemplate] = &[
    t(6, "1:M * 100 changes in 300 seconds. Saving..."),
    t(6, "1:M * Background saving started by pid {n}"),
    t(6, "1:M * DB saved on disk"),
];
const GRAFANA_LOG: &[LogTemplate] = &[
    t(6, "logger=context userId=1 orgId=1 uname=admin t=now method=GET path=/api/dashboards/uid/vps status=200"),
    t(6, "logger=cleanup t=now level=info msg=\"Completed cleanup jobs\" duration={n}ms"),
    t(3, "logger=alerting t=now level=error msg=\"Failed to send alert\" error=\"dial tcp: lookup smtp.example.com\""),
];
const PROM_LOG: &[LogTemplate] = &[
    t(
        6,
        "ts=now caller=compact.go level=info component=tsdb msg=\"write block\" duration={n}ms",
    ),
    t(
        6,
        "ts=now caller=head.go level=info component=tsdb msg=\"Head GC completed\"",
    ),
];
const EXPORTER_LOG: &[LogTemplate] = &[t(
    6,
    "ts=now level=info msg=\"Listening on\" address=[::]:9100",
)];
const KUMA_LOG: &[LogTemplate] = &[
    t(
        6,
        "[MONITOR] INFO: Monitor #1 'blog': Successful Response: {n} ms | Interval: 60 seconds",
    ),
    t(
        3,
        "[MONITOR] WARN: Monitor #3 'old-api': Failing: connect ECONNREFUSED 10.0.0.7:8080",
    ),
];
const HUB_LOG: &[LogTemplate] = &[t(6, "INFO crabeye_hub: agent session up node=vps-showcase")];
const RESTIC_LOG: &[LogTemplate] = &[
    t(6, "processed 1843 files, 412.330 MiB in 0:{n}"),
    t(6, "snapshot 7c1e2a9b saved"),
];

const fn p(private: u16, public: Option<u16>, ip: Option<&'static str>) -> PortSpec {
    PortSpec {
        private,
        public,
        ip,
        proto: "tcp",
    }
}

pub fn containers() -> Vec<ContainerSpec> {
    let base = |name, image, process: Option<ProcessSpec>| ContainerSpec {
        name,
        image,
        project: None,
        service: None,
        labels: &[],
        ports: &[],
        initial_running: true,
        exit_code: 0,
        health: None,
        process: process.unwrap_or(ProcessSpec {
            comm: "sleep",
            argv0: "sleep",
        }),
        chatter: NO_LOG,
        chatter_every_ms: 0,
        cpu_pct: 0.5,
        mem_mb: 32,
        pids: 1,
        size_rw_mb: 12,
    };
    vec![
        ContainerSpec {
            project: Some("blog"),
            service: Some("web"),
            ports: const {
                &[
                    p(80, Some(8080), Some("0.0.0.0")),
                    p(80, Some(8080), Some("::")),
                ]
            },
            health: Some("healthy"),
            chatter: WEB_LOG,
            chatter_every_ms: 2_000,
            cpu_pct: 1.8,
            mem_mb: 24,
            pids: 5,
            ..base(
                "blog-web-1",
                "nginx:1.27-alpine",
                proc("nginx", "nginx: master process nginx -g daemon off;"),
            )
        },
        ContainerSpec {
            project: Some("blog"),
            service: Some("db"),
            ports: const { &[p(5432, Some(5432), Some("127.0.0.1"))] },
            health: Some("healthy"),
            chatter: DB_LOG,
            chatter_every_ms: 9_000,
            cpu_pct: 3.2,
            mem_mb: 210,
            pids: 9,
            ..base(
                "blog-db-1",
                "postgres:16.4",
                proc("postgres", "postgres -c shared_buffers=256MB"),
            )
        },
        ContainerSpec {
            project: Some("blog"),
            service: Some("cache"),
            ports: const { &[p(6379, None, None)] },
            chatter: CACHE_LOG,
            chatter_every_ms: 12_000,
            cpu_pct: 0.4,
            mem_mb: 12,
            pids: 6,
            ..base(
                "blog-cache-1",
                "redis:7.4-alpine",
                proc("redis-server", "redis-server *:6379"),
            )
        },
        ContainerSpec {
            project: Some("monitoring"),
            service: Some("grafana"),
            ports: const { &[p(3000, Some(3000), Some("100.88.12.34"))] },
            health: Some("healthy"),
            chatter: GRAFANA_LOG,
            chatter_every_ms: 6_000,
            cpu_pct: 2.1,
            mem_mb: 96,
            pids: 14,
            ..base(
                "monitoring-grafana-1",
                "grafana/grafana:11.3.0",
                proc("grafana", "grafana server --homepath=/usr/share/grafana"),
            )
        },
        ContainerSpec {
            project: Some("monitoring"),
            service: Some("prometheus"),
            ports: const { &[p(9090, Some(9090), Some("10.0.0.5"))] },
            chatter: PROM_LOG,
            chatter_every_ms: 8_000,
            cpu_pct: 4.7,
            mem_mb: 310,
            pids: 11,
            ..base(
                "monitoring-prometheus-1",
                "prom/prometheus:v2.55.1",
                proc(
                    "prometheus",
                    "/bin/prometheus --config.file=/etc/prometheus/prometheus.yml",
                ),
            )
        },
        ContainerSpec {
            project: Some("monitoring"),
            service: Some("node-exporter"),
            labels: &[("crabeye.protected", "true")],
            ports: const { &[p(9100, Some(9100), Some("127.0.0.1"))] },
            chatter: EXPORTER_LOG,
            chatter_every_ms: 30_000,
            cpu_pct: 0.3,
            mem_mb: 18,
            pids: 5,
            ..base(
                "monitoring-node-exporter-1",
                "prom/node-exporter:v1.8.2",
                proc("node_exporter", "/bin/node_exporter --path.rootfs=/host"),
            )
        },
        ContainerSpec {
            ports: const { &[p(3001, Some(3001), Some("::"))] },
            health: Some("healthy"),
            chatter: KUMA_LOG,
            chatter_every_ms: 7_000,
            cpu_pct: 1.2,
            mem_mb: 140,
            pids: 12,
            ..base(
                "uptime-kuma",
                "louislam/uptime-kuma:1.23.15",
                proc("node", "node server/server.js"),
            )
        },
        ContainerSpec {
            initial_running: false,
            exit_code: 0,
            chatter: RESTIC_LOG,
            ..base(
                "restic-backup",
                "restic/restic:0.17.3",
                proc("restic", "restic backup /data"),
            )
        },
        // Phase 4 reclaim: a stopped one-off a prune removes, and two stopped
        // containers it must keep (by name and by label).
        ContainerSpec {
            initial_running: false,
            exit_code: 0,
            size_rw_mb: 184,
            ..base(
                "old-migration",
                "registry.example.net/app-migrate:2024-11",
                proc("migrate", "migrate --apply"),
            )
        },
        ContainerSpec {
            initial_running: false,
            exit_code: 0,
            size_rw_mb: 61,
            ..base(
                "crabeye-backup",
                "ghcr.io/forked-online/crabeye-backup:0.1.0",
                proc("crabeye-backup", "crabeye-backup --once"),
            )
        },
        ContainerSpec {
            initial_running: false,
            exit_code: 0,
            labels: &[("crabeye.protected", "true")],
            size_rw_mb: 433,
            ..base(
                "db-snapshot",
                "postgres:16.4",
                proc("pg_dump", "pg_dump --format=custom blog"),
            )
        },
        ContainerSpec {
            ports: const { &[p(7474, Some(7474), Some("100.88.12.34"))] },
            chatter: HUB_LOG,
            chatter_every_ms: 30_000,
            cpu_pct: 0.6,
            mem_mb: 28,
            pids: 8,
            ..base(
                "crabeye-hub",
                "ghcr.io/forked-online/crabeye-hub:0.2.0",
                proc(
                    "crabeye-hub",
                    "/usr/local/bin/crabeye-hub serve --db /data/hub.db",
                ),
            )
        },
    ]
}

/// A deterministic 64-hex container id for `name` (FNV-1a seeded splitmix64).
pub fn container_id(name: &str) -> String {
    let mut seed: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        seed ^= u64::from(b);
        seed = seed.wrapping_mul(0x0100_0000_01b3);
    }
    let mut out = String::with_capacity(64);
    for _ in 0..4 {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.push_str(&format!("{z:016x}"));
    }
    out
}

const IPS: &[&str] = &[
    "203.0.113.45",
    "198.51.100.23",
    "100.101.7.12",
    "192.0.2.77",
    "203.0.113.9",
    "198.51.100.140",
    "185.220.101.4",
];
const PATHS: &[&str] = &[
    "/",
    "/posts/rust-on-a-tiny-vps",
    "/posts/tailscale-everything",
    "/about",
    "/tags/linux",
    "/posts/backups-that-restore",
];

/// Fill a [`LogTemplate`] text for counter `n`.
pub fn render(text: &str, n: u64) -> String {
    let pick =
        |list: &[&str]| list[usize::try_from(n % list.len() as u64).unwrap_or(0)].to_string();
    text.replace("{n}", &n.to_string())
        .replace("{ip}", &pick(IPS))
        .replace("{path}", &pick(PATHS))
}
