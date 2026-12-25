//! The showcase catalog: what the simulated VPS serves.

use std::collections::{HashMap, HashSet};

use crabeye_proto::{
    classify_binding, container_protection_reason, is_protected_unit, ContainerId, Exposure,
    UnitName, COMPOSE_PROJECT_LABEL, COMPOSE_SERVICE_LABEL, PROTECTED_CONTAINER_LABEL,
};
use crabeye_sim::catalog::{
    container_id, containers, is_listed, render, unit_graph, units, Initial, SimScope, UnitKind,
    UNIT_ALIASES,
};

#[test]
fn units_are_valid_unique_and_cover_every_showcase_case() {
    let all = units();
    assert!(all.len() >= 12, "about a dozen units, got {}", all.len());
    let mut seen = HashSet::new();
    for u in &all {
        UnitName::parse(u.name).unwrap_or_else(|e| panic!("{}: {e}", u.name));
        assert!(seen.insert((u.scope, u.name)), "duplicate {}", u.name);
        assert!(!u.description.is_empty(), "{} has a description", u.name);
        if u.initial == Initial::Running && u.kind == UnitKind::Service {
            assert!(
                u.process.is_some() || u.main_pid_from_agent,
                "running service {} needs a real MainPID source",
                u.name
            );
        }
    }
    let system = |n: &str| {
        all.iter()
            .find(|u| u.scope == SimScope::System && u.name == n)
            .unwrap_or_else(|| panic!("system unit {n} missing"))
    };
    for n in [
        "nginx.service",
        "postgresql.service",
        "redis-server.service",
    ] {
        let u = system(n);
        assert_eq!(u.initial, Initial::Running, "{n}");
        assert!(!u.chatter.is_empty(), "{n} writes log lines");
    }
    for n in [
        "sshd.service",
        "tailscaled.service",
        "crabeye-agent.service",
    ] {
        let u = system(n);
        assert!(
            is_protected_unit(&UnitName::parse(u.name).expect("name")),
            "{n} protected"
        );
    }
    assert!(
        system("crabeye-agent.service").main_pid_from_agent,
        "MainPID is the showcase agent"
    );
    assert!(
        all.iter().any(|u| u.initial == Initial::Failed),
        "a failed unit"
    );
    assert!(
        all.iter().any(|u| u.initial == Initial::Inactive),
        "an inactive unit"
    );
    assert!(all.iter().any(|u| u.kind == UnitKind::Timer), "a timer");
    assert!(all.iter().any(|u| u.scope == SimScope::User), "a user unit");
    let failing = all
        .iter()
        .find(|u| u.initial == Initial::Failed)
        .expect("failed");
    assert!(
        failing.start_fails,
        "the failed unit fails again when started"
    );
    // Helper process names stay inside the kernel's 15-byte comm.
    for u in &all {
        if let Some(p) = &u.process {
            assert!(p.comm.len() <= 15 && !p.comm.contains('/'), "{}", p.comm);
        }
    }
}

#[test]
fn containers_cover_stacks_protection_and_exposures() {
    let all = containers();
    let mut ids = HashSet::new();
    let mut by_project: HashMap<Option<&str>, Vec<&str>> = HashMap::new();
    for c in &all {
        let id = container_id(c.name);
        ContainerId::parse(&id).unwrap_or_else(|e| panic!("{}: {e}", c.name));
        assert_eq!(id, container_id(c.name), "deterministic id");
        assert!(ids.insert(id), "unique id for {}", c.name);
        assert!(c.process.comm.len() <= 15, "{}", c.process.comm);
        let labels = c.labels_map();
        if let Some(p) = c.project {
            assert_eq!(
                labels.get(COMPOSE_PROJECT_LABEL).map(String::as_str),
                Some(p)
            );
            assert_eq!(
                labels.get(COMPOSE_SERVICE_LABEL).map(String::as_str),
                c.service,
                "{}",
                c.name
            );
        }
        by_project
            .entry(c.project)
            .or_default()
            .push(c.service.unwrap_or(c.name));
    }
    let mut blog = by_project.get(&Some("blog")).cloned().unwrap_or_default();
    blog.sort_unstable();
    assert_eq!(blog, ["cache", "db", "web"]);
    let monitoring = by_project
        .get(&Some("monitoring"))
        .cloned()
        .unwrap_or_default();
    assert!(monitoring.contains(&"grafana") && monitoring.contains(&"prometheus"));
    assert!(
        by_project.get(&None).is_some_and(|s| !s.is_empty()),
        "standalone containers"
    );

    let protected: Vec<_> = all
        .iter()
        .filter(|c| {
            container_protection_reason(
                c.name,
                c.labels_map()
                    .get(PROTECTED_CONTAINER_LABEL)
                    .map(String::as_str),
            )
            .is_some()
        })
        .collect();
    assert!(
        protected.iter().any(|c| c.name.starts_with("crabeye-")),
        "a crabeye-* container"
    );
    assert!(
        protected.iter().any(|c| !c.name.starts_with("crabeye")
            && c.labels_map()
                .get(PROTECTED_CONTAINER_LABEL)
                .map(String::as_str)
                == Some("true")),
        "a container protected by the crabeye.protected=true label"
    );
    assert!(
        protected.iter().any(|c| c.project == Some("monitoring")),
        "a protected member inside a stack, so Restart stack skips it"
    );

    let exposures: Vec<Exposure> = all
        .iter()
        .flat_map(|c| c.ports.iter())
        .filter(|p| p.public.is_some())
        .map(|p| classify_binding(p.ip))
        .collect();
    for e in [
        Exposure::Public,
        Exposure::Loopback,
        Exposure::Tailscale,
        Exposure::PrivateLan,
    ] {
        assert!(exposures.contains(&e), "a port binding classified {e:?}");
    }
    assert!(
        all.iter().any(|c| !c.initial_running),
        "a stopped container"
    );
}

#[test]
fn templates_render_counters_and_rotate_values() {
    let a = render("GET /p/{n} from {ip}", 1);
    let b = render("GET /p/{n} from {ip}", 2);
    assert!(
        a.starts_with("GET /p/1 from ") && b.starts_with("GET /p/2 from "),
        "{a} / {b}"
    );
    assert_ne!(a, b);
    assert!(!a.contains('{') && !b.contains('}'));
    assert_eq!(render("plain", 7), "plain");
}

#[test]
fn the_unit_graph_models_an_alias_a_slice_and_a_power_target() {
    let all = units();
    let kind = |n: &str| {
        all.iter()
            .find(|u| u.scope == SimScope::System && u.name == n)
            .unwrap_or_else(|| panic!("{n} missing"))
            .kind
    };
    assert_eq!(kind("system.slice"), UnitKind::Slice);
    assert_eq!(kind("poweroff.target"), UnitKind::Target);
    assert_eq!(kind("systemd-resolved.service"), UnitKind::Service);
    assert!(UNIT_ALIASES.contains(&(
        SimScope::System,
        "systemd-resolved.service",
        "dbus-org.freedesktop.resolve1.service"
    )));
    let resolved = unit_graph(&all, SimScope::System, "systemd-resolved.service");
    assert_eq!(
        resolved.names,
        vec!["systemd-resolved.service", "dbus-org.freedesktop.resolve1.service"]
    );
    let slice = unit_graph(&all, SimScope::System, "system.slice");
    for n in ["sshd.service", "tailscaled.service", "crabeye-agent.service", "nginx.service"] {
        assert!(slice.required_by.iter().any(|r| r == n), "{n} in system.slice");
    }
    let nginx = unit_graph(&all, SimScope::System, "nginx.service");
    assert_eq!(nginx.requires, vec!["system.slice"]);
    assert_eq!(nginx.conflicts, vec!["shutdown.target"]);
    let off = unit_graph(&all, SimScope::System, "poweroff.target");
    assert_eq!(off.requires, vec!["systemd-poweroff.service"]);
    assert!(unit_graph(&all, SimScope::User, "syncthing.service").requires.is_empty());
}

#[test]
fn the_unit_graph_models_the_docker_socket_cascade_and_containerd() {
    // R3-M1: like the packaged units, docker.service Requires=docker.socket
    // (so docker.socket is RequiredBy=docker.service) and Wants=containerd.service.
    let all = units();
    let socket = unit_graph(&all, SimScope::System, "docker.socket");
    assert_eq!(socket.required_by, vec!["docker.service"]);
    let docker = unit_graph(&all, SimScope::System, "docker.service");
    assert_eq!(docker.requires, vec!["system.slice", "docker.socket"]);
    assert_eq!(docker.wants, vec!["containerd.service"]);
    let containerd = unit_graph(&all, SimScope::System, "containerd.service");
    assert_eq!(containerd.wanted_by, vec!["docker.service"]);
    assert!(unit_graph(&all, SimScope::System, "nginx.service").wants.is_empty());
}

#[test]
fn shutdown_target_is_required_by_the_loaded_power_services() {
    // R4-M2: on real systemd the power services are loaded (inactive) and
    // Requires=shutdown.target, so shutdown.target is RequiredBy= them. Every
    // default-dependency service Conflicts=shutdown.target, so a start's stop
    // walk reaches them; the sim must show that shape.
    let all = units();
    let power = [
        "systemd-poweroff.service",
        "systemd-reboot.service",
        "systemd-halt.service",
    ];
    let shutdown = unit_graph(&all, SimScope::System, "shutdown.target");
    assert_eq!(shutdown.required_by, power);
    for n in power {
        let u = all
            .iter()
            .find(|u| u.scope == SimScope::System && u.name == n)
            .unwrap_or_else(|| panic!("{n} is loaded"));
        assert_eq!(u.initial, Initial::Inactive, "{n}");
        assert!(u.process.is_none(), "{n}");
        assert!(!is_listed(u), "{n} is graph-only, like the targets and the slice");
        let g = unit_graph(&all, SimScope::System, n);
        // DefaultDependencies=no: no system.slice, no Conflicts=shutdown.target.
        assert_eq!(g.requires, vec!["shutdown.target"], "{n}");
        assert!(g.conflicts.is_empty(), "{n}");
    }
    for u in &all {
        assert_eq!(
            is_listed(u),
            !matches!(u.kind, UnitKind::Target | UnitKind::Slice) && !power.contains(&u.name),
            "{}",
            u.name
        );
    }
    let slice = unit_graph(&all, SimScope::System, "system.slice");
    for n in power {
        assert!(!slice.required_by.iter().any(|r| r == n), "{n} has no default deps");
    }
}
