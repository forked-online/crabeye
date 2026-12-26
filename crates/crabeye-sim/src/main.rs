//! `crabeye-sim serve --dir DIR`: the simulated VPS for `demo.sh --showcase`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use crabeye_sim::helpers::{run_idle, IDLE_PARENT_ENV};
use crabeye_sim::runtime::{run, SimOptions};

#[derive(Parser)]
#[command(
    name = "crabeye-sim",
    about = "Simulated VPS for the Crabeye showcase demo (demo tooling only)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the simulated systemd buses, Docker Engine and journal in DIR.
    Serve {
        #[arg(long)]
        dir: PathBuf,
        /// The journalctl stand-in (default: crabeye-sim-journalctl next to this binary).
        #[arg(long)]
        journalctl_exe: Option<PathBuf>,
        /// The Fail2ban/UFW/nft/sshd stand-in (default: crabeye-sim-sectool
        /// next to this binary, when it exists).
        #[arg(long)]
        sectool_exe: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    if let Some(parent) = std::env::var_os(IDLE_PARENT_ENV) {
        run_idle(&parent.to_string_lossy());
    }
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Serve {
            dir,
            journalctl_exe,
            sectool_exe,
        } => {
            let exe = std::env::current_exe().context("locating crabeye-sim")?;
            let journalctl_exe = match journalctl_exe {
                Some(p) => p,
                None => exe
                    .parent()
                    .context("crabeye-sim has no parent directory")?
                    .join("crabeye-sim-journalctl"),
            };
            let sectool_exe = sectool_exe.or_else(|| {
                exe.parent()
                    .map(|d| d.join("crabeye-sim-sectool"))
                    .filter(|p| p.is_file())
            });
            let opts = SimOptions {
                dir,
                helper_exe: exe,
                journalctl_exe,
                sectool_exe,
            };
            let rt = tokio::runtime::Runtime::new().context("tokio runtime")?;
            rt.block_on(run(opts, shutdown_signal()))
        }
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}
