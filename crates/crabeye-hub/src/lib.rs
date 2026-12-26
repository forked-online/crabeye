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
/// `shutdown` resolves. Live WebSocket sessions are told to close on shutdown,
/// then the stop waits up to `shutdown_grace` for action tasks. At start,
/// audit rows a previous hub left pending are failed ("outcome unknown").
pub async fn serve(
    listener: tokio::net::TcpListener,
    db: Arc<db::Db>,
    opts: HubOptions,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    api::run_db(db.clone(), |db| db.mark_all_offline())
        .await
        .map_err(std::io::Error::other)?;
    // R4-L1: rows left pending by a hub that stopped or crashed before the
    // verdict; nothing in this process owns them. Recent firewall change rows
    // are the agent's (dead-man's switch) and wait for its FirewallResolved.
    let stranded = api::run_db(db.clone(), |db| {
        let now = db::now_ms();
        let horizon = i64::try_from(api::STRANDED_FIREWALL_HORIZON.as_millis()).unwrap_or(i64::MAX);
        db.audit_fail_stranded(
            api::STRANDED_AUDIT_MESSAGE,
            now,
            api::STRANDED_FIREWALL_MESSAGE,
            now.saturating_sub(horizon),
        )
    })
    .await
    .map_err(std::io::Error::other)?;
    if stranded > 0 {
        tracing::warn!("finalized {stranded} audit row(s) left pending by the previous hub as failed (outcome unknown)");
    }
    let actions = Arc::new(api::ActionTasks::default());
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
        actions: actions.clone(),
    };
    let grace = state.opts.shutdown_grace;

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
        .await?;
    // R4-L1: action tasks whose client walked away are not HTTP connections;
    // wait (bounded) for them to finalize their audit rows. Agent sessions
    // have closed, so their waits end at once ("agent disconnected").
    if !actions.wait_idle(grace).await {
        tracing::warn!(
            "{} action task(s) still running after {} ms; their rows are failed at the next start",
            actions.running(),
            grace.as_millis()
        );
    }
    Ok(())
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
