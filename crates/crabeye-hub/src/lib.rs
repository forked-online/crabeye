//! 24/7 fleet aggregator, WebSocket stream broker, SQLite WAL store, and API server.

pub mod api;
pub mod broker;
pub mod db;
pub mod storage;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

pub use api::{AppState, HubOptions};
pub use crabeye_proto::{MAX_WS_FRAME_BYTES, PROTOCOL_VERSION};

/// Build state, start background tasks (vitals retention) and serve until
/// `shutdown` resolves. Live WebSocket sessions are told to close on shutdown.
pub async fn serve(
    listener: tokio::net::TcpListener,
    db: Arc<db::Db>,
    opts: HubOptions,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    api::run_db(db.clone(), |db| db.mark_all_offline())
        .await
        .map_err(std::io::Error::other)?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut opts = opts;
    // The bound address is the hub's own (protected from bans and denies).
    if let Ok(addr) = listener.local_addr() {
        let ip = crabeye_proto::security::canonical_ip(addr.ip());
        if !ip.is_unspecified() && !opts.hub_ips.contains(&ip) {
            opts.hub_ips.push(ip);
        }
    }
    let state = AppState {
        broker: Arc::new(broker::Broker::new(opts.process_interval_ms)),
        tickets: Arc::new(api::ticket::TicketStore::new(
            opts.ws_ticket_ttl,
            opts.ws_ticket_cap,
        )),
        opts: Arc::new(opts),
        db,
        shutdown: stop_rx.clone(),
    };

    let retention_db = state.db.clone();
    let retention_ms = state.opts.vitals_retention_ms;
    let mut retention_stop = stop_rx;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let cutoff = db::now_ms().saturating_sub(retention_ms);
                    match api::run_db(retention_db.clone(), move |db| db.prune_vitals(cutoff)).await {
                        Ok(n) if n > 0 => tracing::info!("pruned {n} vitals samples"),
                        Ok(_) => {}
                        Err(e) => tracing::warn!("could not prune vitals: {e}"),
                    }
                }
                _ = retention_stop.changed() => break,
            }
        }
    });

    let app = api::router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
        .with_graceful_shutdown(async move {
            shutdown.await;
            let _ = stop_tx.send(true);
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_shares_protocol_constants() {
        assert_eq!(PROTOCOL_VERSION, 4);
        assert_eq!(MAX_WS_FRAME_BYTES, 4 * 1024 * 1024);
    }
}
