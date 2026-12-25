//! `crabeye-hub` CLI: `serve`, `token create|list|revoke`, `ui-token create|list|revoke`.

use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use crabeye_hub::db::Db;
use crabeye_hub::HubOptions;

const DEFAULT_DB: &str = "/var/lib/crabeye/hub.db";

#[derive(Parser)]
#[command(name = "crabeye-hub", version, about = "Crabeye fleet hub")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the API, WebSocket broker and static UI server.
    Serve {
        /// Optional TOML file with `db`, `bind` and `ui_dist` keys (flags win).
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        /// Bind address; use the node's Tailscale IP in production.
        #[arg(long)]
        bind: Option<SocketAddr>,
        /// Directory with the built React UI (`apps/ui/dist`).
        #[arg(long)]
        ui_dist: Option<PathBuf>,
        /// An address agents dial to reach this hub (e.g. its Tailscale IP
        /// when binding 0.0.0.0); never banned or denied (repeatable).
        #[arg(long = "public-ip")]
        public_ip: Vec<std::net::IpAddr>,
    },
    /// Per-node agent enrollment tokens.
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// UI bearer tokens.
    UiToken {
        #[command(subcommand)]
        cmd: UiTokenCmd,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Register a node. Prints the token once, or writes a 0600 agent config.
    Create {
        #[arg(long, default_value = DEFAULT_DB)]
        db: PathBuf,
        #[arg(long)]
        name: String,
        /// Write `hub_url` + `token` to this new file (mode 0600) instead of printing.
        #[arg(long, requires = "hub_url")]
        write_agent_config: Option<PathBuf>,
        /// e.g. ws://100.85.184.35:7474/ws/agent
        #[arg(long)]
        hub_url: Option<String>,
    },
    List {
        #[arg(long, default_value = DEFAULT_DB)]
        db: PathBuf,
    },
    Revoke {
        #[arg(long, default_value = DEFAULT_DB)]
        db: PathBuf,
        #[arg(long)]
        name: String,
    },
}

#[derive(Subcommand)]
enum UiTokenCmd {
    /// Create a UI token; prints it once on stdout.
    Create {
        #[arg(long, default_value = DEFAULT_DB)]
        db: PathBuf,
        #[arg(long)]
        label: String,
    },
    List {
        #[arg(long, default_value = DEFAULT_DB)]
        db: PathBuf,
    },
    Revoke {
        #[arg(long, default_value = DEFAULT_DB)]
        db: PathBuf,
        #[arg(long)]
        label: String,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServeFile {
    db: Option<PathBuf>,
    bind: Option<SocketAddr>,
    ui_dist: Option<PathBuf>,
}

#[derive(Serialize)]
struct AgentConfigOut<'a> {
    hub_url: &'a str,
    token: &'a str,
}

/// Create a new file with mode 0600 (fails if it already exists).
fn write_secret_file(path: &Path, contents: &str) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(contents.as_bytes())?;
    Ok(())
}

fn open_db(path: &Path) -> Result<Db> {
    Db::open(path).with_context(|| format!("opening database {}", path.display()))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().cmd {
        Cmd::Serve {
            config,
            db,
            bind,
            ui_dist,
            public_ip,
        } => {
            let file: ServeFile = match config {
                Some(p) => toml::from_str(
                    &std::fs::read_to_string(&p)
                        .with_context(|| format!("reading {}", p.display()))?,
                )
                .with_context(|| format!("parsing {}", p.display()))?,
                None => ServeFile::default(),
            };
            let db_path = db.or(file.db).unwrap_or_else(|| PathBuf::from(DEFAULT_DB));
            let bind = bind
                .or(file.bind)
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 7474)));
            let ui_dist = ui_dist.or(file.ui_dist);
            if let Some(d) = &ui_dist {
                if !d.join("index.html").is_file() {
                    bail!(
                        "--ui-dist {} has no index.html (run `pnpm build` in apps/ui)",
                        d.display()
                    );
                }
            }
            if bind.ip().is_unspecified() {
                tracing::warn!("binding {bind}: the hub is reachable on every interface; prefer the Tailscale IP");
            }
            let db = Arc::new(open_db(&db_path)?);
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .with_context(|| format!("binding {bind}"))?;
            tracing::info!("crabeye-hub listening on http://{bind}");
            let opts = HubOptions {
                ui_dist,
                hub_ips: public_ip,
                ..HubOptions::default()
            };
            crabeye_hub::serve(listener, db, opts, shutdown_signal()).await?;
        }
        Cmd::Token { cmd } => match cmd {
            TokenCmd::Create {
                db,
                name,
                write_agent_config,
                hub_url,
            } => {
                let db = open_db(&db)?;
                let (node, token) = db.create_node(&name)?;
                match (write_agent_config, hub_url) {
                    (Some(path), Some(url)) => {
                        if !(url.starts_with("ws://") || url.starts_with("wss://")) {
                            bail!("--hub-url must start with ws:// or wss://");
                        }
                        let toml = toml::to_string(&AgentConfigOut {
                            hub_url: &url,
                            token: &token,
                        })?;
                        write_secret_file(&path, &toml)?;
                        eprintln!(
                            "node '{}' ({}) registered; agent config written to {} (0600)",
                            node.name,
                            node.id,
                            path.display()
                        );
                    }
                    _ => {
                        eprintln!(
                            "node '{}' ({}) registered; token (shown once):",
                            node.name, node.id
                        );
                        println!("{token}");
                    }
                }
            }
            TokenCmd::List { db } => {
                for n in open_db(&db)?.list_nodes()? {
                    println!(
                        "{}\t{}\t{}",
                        n.name,
                        n.id,
                        if n.revoked {
                            "revoked"
                        } else if n.online {
                            "online"
                        } else {
                            "offline"
                        }
                    );
                }
            }
            TokenCmd::Revoke { db, name } => {
                open_db(&db)?.revoke_node(&name)?;
                eprintln!("node '{name}' revoked");
            }
        },
        Cmd::UiToken { cmd } => match cmd {
            UiTokenCmd::Create { db, label } => {
                let (row, token) = open_db(&db)?.create_ui_token(&label)?;
                eprintln!(
                    "ui token '{}' ({}) created; token (shown once):",
                    row.label, row.id
                );
                println!("{token}");
            }
            UiTokenCmd::List { db } => {
                for t in open_db(&db)?.list_ui_tokens()? {
                    println!(
                        "{}\t{}\t{}",
                        t.label,
                        t.id,
                        if t.revoked { "revoked" } else { "active" }
                    );
                }
            }
            UiTokenCmd::Revoke { db, label } => {
                open_db(&db)?.revoke_ui_token(&label)?;
                eprintln!("ui token '{label}' revoked");
            }
        },
    }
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
