//! `crabeye-agent --config /etc/crabeye/agent.toml`

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use crabeye_agent::config::load_config;
use crabeye_agent::ws_client::{run_forever, AgentRuntime};

#[derive(Parser)]
#[command(
    name = "crabeye-agent",
    version,
    about = "Crabeye least-privilege node agent"
)]
struct Cli {
    /// TOML file with `hub_url` and `token` (keep it 0600).
    #[arg(long, default_value = "/etc/crabeye/agent.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let (cfg, warning) =
        load_config(&cli.config).with_context(|| format!("loading {}", cli.config.display()))?;
    if let Some(w) = warning {
        tracing::warn!("{w}");
    }
    tracing::info!(
        "crabeye-agent v{} (pid {}) dialing {}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        cfg.hub_url
    );
    let rt = AgentRuntime::for_config(&cfg);
    run_forever(cfg, rt, shutdown_signal()).await;
    Ok(())
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            // Still stop on Ctrl-C rather than never.
            tracing::warn!(
                "could not install the SIGTERM handler ({e}); only Ctrl-C will stop this process"
            );
            if let Err(e) = tokio::signal::ctrl_c().await {
                tracing::error!("could not listen for Ctrl-C either: {e}");
                std::future::pending::<()>().await;
            }
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
}
