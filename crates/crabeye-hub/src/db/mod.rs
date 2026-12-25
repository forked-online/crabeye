//! SQLite (WAL) store: node registry + hashed tokens, UI tokens, downsampled
//! vitals and the audit log. Process snapshots are never written here.

pub mod audit;
pub mod nodes;
pub mod vitals;

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rand::RngCore;
use rusqlite::Connection;
use sha2::{Digest, Sha256};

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
    /// The blocking task that ran the query panicked or was cancelled.
    #[error("database task failed: {0}")]
    Task(String),
}

/// Ordered schema migrations; `PRAGMA user_version` records how many ran.
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE nodes (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    token_hash BLOB NOT NULL,
    revoked_at INTEGER,
    os_name TEXT,
    kernel TEXT,
    arch TEXT,
    tailscale_ip TEXT,
    host_info_json TEXT,
    capabilities_json TEXT,
    last_seen_ms INTEGER,
    online INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE ui_tokens (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    token_hash BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER
);
CREATE TABLE vitals_samples (
    node_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    cpu_pct REAL NOT NULL,
    load_1m REAL NOT NULL,
    mem_used_bytes INTEGER NOT NULL,
    mem_total_bytes INTEGER NOT NULL,
    swap_used_bytes INTEGER NOT NULL,
    uptime_secs INTEGER NOT NULL,
    PRIMARY KEY (node_id, ts_ms)
);
CREATE TABLE audit_log (
    id TEXT PRIMARY KEY,
    created_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    actor TEXT NOT NULL,
    node_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    result_message TEXT
);
CREATE INDEX audit_log_created ON audit_log (created_at_ms);
"#,
// 2: structured verdict reports (stack restarts); NULL for Phase 1 rows.
r#"
ALTER TABLE audit_log ADD COLUMN result_report_json TEXT;
"#];

pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    /// Open (or create) a database file in WAL mode and run pending migrations.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, DbError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self, DbError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        migrate(&mut conn, MIGRATIONS)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock only means another thread panicked mid-query; the
        // connection itself is still usable.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn journal_mode(&self) -> Result<String, DbError> {
        Ok(self
            .conn()
            .query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?
            .to_lowercase())
    }

    pub fn schema_version(&self) -> Result<i64, DbError> {
        Ok(self
            .conn()
            .query_row("PRAGMA user_version", [], |r| r.get(0))?)
    }
}

/// Apply `migrations[user_version..]`, each in one transaction together with
/// its `user_version` bump: a migration is either fully applied and counted,
/// or (on any error, the transaction rolls back) not at all.
pub fn migrate(conn: &mut Connection, migrations: &[&str]) -> Result<(), DbError> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let start = usize::try_from(current).unwrap_or(usize::MAX);
    // Red: the old two-step form (the version bump outside the transaction).
    for (i, sql) in migrations.iter().enumerate().skip(start) {
        conn.execute_batch(&format!("BEGIN;{sql}COMMIT;"))?;
        let version = i64::try_from(i + 1).unwrap_or(i64::MAX);
        conn.pragma_update(None, "user_version", version)?;
    }
    Ok(())
}

/// SHA-256 of a token. Plaintext tokens are never stored.
pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Constant-time comparison of two token hashes.
pub(crate) fn hashes_match(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// New random bearer token: `<prefix>_` + 64 hex chars (256 bits).
pub fn generate_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

pub(crate) fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
