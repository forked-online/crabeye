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
