//! Drift check for the shipped sudoers file: exactly the helper path, an
//! empty argument list, no wildcard, no `ALL` command, no SETENV.

use crabeye_proto::sec_helper::SEC_HELPER_PATH;

fn rules() -> Vec<String> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/sudoers/crabeye-sec");
    std::fs::read_to_string(path)
        .expect("deploy/sudoers/crabeye-sec")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

#[test]
fn sudoers_allows_exactly_the_helper_with_no_arguments() {
    let rules = rules();
    assert_eq!(
        rules,
        [
            format!("Cmnd_Alias CRABEYE_SEC = {SEC_HELPER_PATH} \"\""),
            "Defaults!CRABEYE_SEC env_reset, !setenv, !requiretty, !lecture".to_string(),
            "crabeye ALL=(root) NOPASSWD: CRABEYE_SEC".to_string(),
        ]
    );
    for l in &rules {
        assert!(!l.contains(['*', '?', '[']), "no wildcard: {l}");
        assert!(!l.contains("SETENV"), "no SETENV: {l}");
        if let Some((_, cmds)) = l.split_once("NOPASSWD:") {
            assert_eq!(cmds.trim(), "CRABEYE_SEC", "only the alias, never ALL: {l}");
        }
    }
}

fn deploy(path: &str) -> String {
    std::fs::read_to_string(format!("{}/../../deploy/{path}", env!("CARGO_MANIFEST_DIR"))).expect(path)
}

/// Paths a sandbox setting may name without '-': they exist on every host.
const ALWAYS_THERE: &[&str] = &["/run"];

#[test]
fn shipped_units_never_fail_on_a_missing_optional_path() {
    // P3-B3: ReadWritePaths= entries without '-' must exist, or the unit fails
    // with 226/NAMESPACE: /var/lib/crabeye-sec was never created, jail.d is
    // missing without Fail2ban, /etc/ufw without UFW.
    for unit in [
        "systemd/crabeye-agent.service",
        "systemd/crabeye-agent.service.d/10-sec-helper.conf",
        "systemd/crabeye-sec-sweep.service",
        "systemd/crabeye-hub.service",
    ] {
        let text = deploy(unit);
        // StateDirectory= directories are created before the sandbox is set up.
        let created: Vec<String> = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("StateDirectory="))
            .flat_map(str::split_whitespace)
            .map(|d| format!("/var/lib/{d}"))
            .collect();
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            let Some((key, value)) = line.split_once('=') else { continue };
            if !matches!(key.trim(), "ReadWritePaths" | "ReadOnlyPaths" | "InaccessiblePaths" | "ExecPaths" | "NoExecPaths") {
                continue;
            }
            for path in value.split_whitespace() {
                let bare = path.trim_start_matches(['-', '+']);
                assert!(
                    path.starts_with('-') || ALWAYS_THERE.contains(&bare) || created.iter().any(|c| c == bare),
                    "{unit}: {key}={path} fails the unit when the path is missing; prefix it with '-'"
                );
            }
        }
    }
    let dropin = deploy("systemd/crabeye-agent.service.d/10-sec-helper.conf");
    let rw: Vec<&str> = dropin
        .lines()
        .filter_map(|l| l.trim().strip_prefix("ReadWritePaths="))
        .flat_map(str::split_whitespace)
        .collect();
    for want in ["-/var/lib/crabeye-sec", "-/etc/ufw", "-/etc/default/ufw", "-/etc/fail2ban/jail.d"] {
        assert!(rw.contains(&want), "{want} in {rw:?}");
    }
    assert!(!rw.iter().any(|p| p.trim_start_matches('-') == "/etc"), "never all of /etc: {rw:?}");
}

#[test]
fn the_readme_creates_the_root_owned_state_directory_before_the_drop_in() {
    let readme = deploy("sudoers/README.md");
    let mkdir = readme
        .find("install -d -m 0700 -o root -g root /var/lib/crabeye-sec")
        .expect("the README creates /var/lib/crabeye-sec (0700, root)");
    let dropin = readme.find("10-sec-helper.conf").expect("drop-in step");
    assert!(mkdir < dropin, "the state directory exists before the agent restarts with the drop-in");
}

/// SMART through the helper (root inside the agent's sandbox): SATA ioctls
/// need CAP_SYS_RAWIO and NVMe admin commands CAP_SYS_ADMIN, and sudo cannot
/// gain a capability the unit's bounding set lacks.
#[test]
fn the_drop_in_keeps_the_capabilities_smartctl_needs_and_the_readme_names_smartctl() {
    let dropin = deploy("systemd/crabeye-agent.service.d/10-sec-helper.conf");
    let bounding: Vec<&str> = dropin
        .lines()
        .filter_map(|l| l.trim().strip_prefix("CapabilityBoundingSet="))
        .flat_map(str::split_whitespace)
        .collect();
    for cap in ["CAP_SYS_RAWIO", "CAP_SYS_ADMIN"] {
        assert!(bounding.contains(&cap), "{cap} in CapabilityBoundingSet {bounding:?}");
    }
    let readme = deploy("sudoers/README.md");
    for want in [crabeye_proto::SMARTCTL_PATH, "CAP_SYS_RAWIO", "CAP_SYS_ADMIN"] {
        assert!(readme.contains(want), "deploy/sudoers/README.md names {want}");
    }
}
