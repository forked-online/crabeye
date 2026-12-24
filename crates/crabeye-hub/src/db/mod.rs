//! SQLite (WAL) store: node registry + hashed tokens, UI tokens, downsampled
//! vitals and the audit log. Process snapshots are never written here.

pub mod audit;
pub mod nodes;
pub mod vitals;

use std::path::Path;
use std::sync::Mutex;

use rusqlite::Connection;

pub use nodes::{NodeRow, UiTokenRow};

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
}

pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    pub fn open(_path: &Path) -> Result<Self, DbError> {
        let _ = Connection::open_in_memory;
        todo!("M4 green: Db::open")
    }

    pub fn open_in_memory() -> Result<Self, DbError> {
        todo!("M4 green: Db::open_in_memory")
    }

    pub fn journal_mode(&self) -> Result<String, DbError> {
        let _ = &self.conn;
        todo!()
    }

    pub fn schema_version(&self) -> Result<i64, DbError> {
        todo!()
    }
}

/// SHA-256 of a token. Plaintext tokens are never stored.
pub fn hash_token(_token: &str) -> [u8; 32] {
    todo!()
}

/// New random bearer token: `<prefix>_` + 64 hex chars (256 bits).
pub fn generate_token(_prefix: &str) -> String {
    todo!()
}

pub fn now_ms() -> i64 {
    todo!()
}
