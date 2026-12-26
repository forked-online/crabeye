//! Stand-in for `fail2ban-client`, `ufw`, `nft` and `sshd` on the simulated
//! VPS (demo tooling only). `crabeye-sim` copies this binary into
//! `<sim>/sec-bin/<tool>`; it picks the tool from its own file name and its
//! state from `<sim>/sec-root` (the helper clears the environment, so
//! nothing comes from env). Accepts only the helper's argv shapes.

use std::io::Write;
use std::path::PathBuf;

use crabeye_sim::security::{run_tool, SecPaths};

fn main() {
    let exe = std::env::args_os()
        .next()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_default();
    let tool = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some(paths) = SecPaths::for_tool(&exe) else {
        eprintln!("crabeye-sim-sectool: run me from <sim>/sec-bin/<tool>");
        std::process::exit(2);
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = run_tool(&paths, &tool, &args);
    print!("{}", out.stdout);
    eprint!("{}", out.stderr);
    let _ = std::io::stdout().flush();
    std::process::exit(out.code);
}
