//! `POST /api/ws-ticket`: a single-use, short-lived ticket for `/ws/ui`, so the
//! long-lived UI token never travels in a URL (browsers cannot set headers on
//! a WebSocket). Tickets live in memory only, stored as SHA-256 hashes, are
//! consumed on first use and expire after `HubOptions::ws_ticket_ttl`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use tokio::time::Instant;

use crabeye_proto::WsTicket;

use super::{AppState, UiActor};
use crate::db::{generate_token, hash_token, hashes_match};

/// Ticket prefix (the rest is 256 random bits in hex).
pub const TICKET_PREFIX: &str = "ce_wst";

struct Entry {
    hash: [u8; 32],
    actor: String,
    expires: Instant,
}

/// Outstanding tickets, keyed by their hash.
pub struct TicketStore {
    ttl: Duration,
    cap: usize,
    entries: Mutex<HashMap<[u8; 32], Entry>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IssueError {
    /// `cap` tickets are outstanding and none has expired.
    Full,
}

impl TicketStore {
    pub fn new(ttl: Duration, cap: usize) -> Self {
        Self {
            ttl,
            cap,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// A new ticket for `actor`. Expired tickets are swept first.
    pub fn issue(&self, actor: &str) -> Result<String, IssueError> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|_, e| e.expires > now);
        if entries.len() >= self.cap {
            return Err(IssueError::Full);
        }
        let ticket = generate_token(TICKET_PREFIX);
        let hash = hash_token(&ticket);
        entries.insert(
            hash,
            Entry {
                hash,
                actor: actor.to_string(),
                expires: now + self.ttl,
            },
        );
        Ok(ticket)
    }

    /// Consume `ticket`: the actor it was issued to, or `None` if it is
    /// unknown, already used or expired. A ticket works once either way.
    pub fn redeem(&self, ticket: &str) -> Option<String> {
        let hash = hash_token(ticket);
        let entry = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&hash)?;
        (hashes_match(&entry.hash, &hash) && entry.expires > Instant::now()).then_some(entry.actor)
    }

    pub fn outstanding(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

pub async fn issue(UiActor(actor): UiActor, State(st): State<AppState>) -> Response {
    match st.tickets.issue(&actor) {
        Ok(ticket) => Json(WsTicket {
            ticket,
            expires_in_ms: u64::try_from(st.tickets.ttl().as_millis()).unwrap_or(u64::MAX),
        })
        .into_response(),
        Err(IssueError::Full) => (
            StatusCode::TOO_MANY_REQUESTS,
            "too many outstanding WebSocket tickets; retry shortly",
        )
            .into_response(),
    }
}
