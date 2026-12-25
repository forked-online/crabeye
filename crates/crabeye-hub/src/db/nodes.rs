//! Node registry, per-node agent tokens and UI bearer tokens.

use crabeye_proto::{HostInfo, NodeCapabilities};
use rusqlite::{params, OptionalExtension, Row};

use super::{generate_token, hash_token, hashes_match, new_id, now_ms, Db, DbError};

#[derive(Debug, Clone, PartialEq)]
pub struct NodeRow {
    pub id: String,
    pub name: String,
    pub revoked: bool,
    pub host_info: Option<HostInfo>,
    pub capabilities: Option<NodeCapabilities>,
    pub last_seen_ms: Option<i64>,
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiTokenRow {
    pub id: String,
    pub label: String,
    pub created_at_ms: i64,
    pub revoked: bool,
}

const NODE_COLS: &str =
    "id, name, revoked_at, host_info_json, capabilities_json, last_seen_ms, online";

fn node_from_row(r: &Row<'_>) -> rusqlite::Result<NodeRow> {
    let host: Option<String> = r.get(3)?;
    let caps: Option<String> = r.get(4)?;
    Ok(NodeRow {
        id: r.get(0)?,
        name: r.get(1)?,
        revoked: r.get::<_, Option<i64>>(2)?.is_some(),
        host_info: host.and_then(|s| serde_json::from_str(&s).ok()),
        capabilities: caps.and_then(|s| serde_json::from_str(&s).ok()),
        last_seen_ms: r.get(5)?,
        online: r.get::<_, i64>(6)? != 0,
    })
}

fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation)
}

fn validate_name(what: &str, name: &str) -> Result<(), DbError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(DbError::Conflict(format!(
            "{what} must be 1-64 chars of [A-Za-z0-9._-]"
        )))
    }
}

impl Db {
    /// Register a node; returns the row and its plaintext token (shown once).
    pub fn create_node(&self, name: &str) -> Result<(NodeRow, String), DbError> {
        validate_name("node name", name)?;
        let token = generate_token("ce_agent");
        let id = new_id();
        self.conn()
            .execute(
                "INSERT INTO nodes (id, name, token_hash) VALUES (?1, ?2, ?3)",
                params![id, name, hash_token(&token).to_vec()],
            )
            .map_err(|e| {
                if is_unique_violation(&e) {
                    DbError::Conflict(format!("node '{name}' already exists"))
                } else {
                    DbError::Sqlite(e)
                }
            })?;
        let row = self
            .get_node(&id)?
            .ok_or_else(|| DbError::NotFound(id.clone()))?;
        Ok((row, token))
    }

    pub fn list_nodes(&self) -> Result<Vec<NodeRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!("SELECT {NODE_COLS} FROM nodes ORDER BY name"))?;
        let rows = stmt.query_map([], node_from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn get_node(&self, id: &str) -> Result<Option<NodeRow>, DbError> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {NODE_COLS} FROM nodes WHERE id = ?1"),
                [id],
                node_from_row,
            )
            .optional()?)
    }

    pub fn revoke_node(&self, name_or_id: &str) -> Result<(), DbError> {
        let n = self.conn().execute(
            "UPDATE nodes SET revoked_at = ?1, online = 0 WHERE (name = ?2 OR id = ?2) AND revoked_at IS NULL",
            params![now_ms(), name_or_id],
        )?;
        if n == 0 {
            return Err(DbError::NotFound(format!("active node '{name_or_id}'")));
        }
        Ok(())
    }

    /// Constant-time check of `token` against every active node's hash.
    pub fn authenticate_agent(&self, token: &str) -> Result<Option<NodeRow>, DbError> {
        if token.is_empty() {
            return Ok(None);
        }
        let want = hash_token(token);
        let matched = {
            let conn = self.conn();
            let mut stmt =
                conn.prepare("SELECT id, token_hash FROM nodes WHERE revoked_at IS NULL")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            let mut found = None;
            for row in rows {
                let (id, hash) = row?;
                if hashes_match(&hash, &want) && found.is_none() {
                    found = Some(id);
                }
            }
            found
        };
        match matched {
            Some(id) => self.get_node(&id),
            None => Ok(None),
        }
    }

    pub fn record_hello(
        &self,
        id: &str,
        info: &HostInfo,
        caps: &NodeCapabilities,
        now_ms: i64,
    ) -> Result<(), DbError> {
        self.conn().execute(
            "UPDATE nodes SET os_name = ?2, kernel = ?3, arch = ?4, tailscale_ip = ?5,
                 host_info_json = ?6, capabilities_json = ?7, last_seen_ms = ?8
             WHERE id = ?1",
            params![
                id,
                info.os_name,
                info.kernel,
                info.arch,
                info.tailscale_ip,
                serde_json::to_string(info)?,
                serde_json::to_string(caps)?,
                now_ms
            ],
        )?;
        Ok(())
    }

    /// `CapabilitiesChanged` after `Hello` (a bus or the Docker socket came or went).
    pub fn set_capabilities(&self, id: &str, caps: &NodeCapabilities) -> Result<(), DbError> {
        self.conn().execute(
            "UPDATE nodes SET capabilities_json = ?2 WHERE id = ?1",
            params![id, serde_json::to_string(caps)?],
        )?;
        Ok(())
    }

    pub fn set_online(&self, id: &str, online: bool, now_ms: i64) -> Result<(), DbError> {
        self.conn().execute(
            "UPDATE nodes SET online = ?2, last_seen_ms = ?3 WHERE id = ?1",
            params![id, i64::from(online), now_ms],
        )?;
        Ok(())
    }

    pub fn mark_all_offline(&self) -> Result<(), DbError> {
        self.conn().execute("UPDATE nodes SET online = 0", [])?;
        Ok(())
    }

    pub fn create_ui_token(&self, label: &str) -> Result<(UiTokenRow, String), DbError> {
        validate_name("ui token label", label)?;
        let token = generate_token("ce_ui");
        let row = UiTokenRow {
            id: new_id(),
            label: label.to_string(),
            created_at_ms: now_ms(),
            revoked: false,
        };
        self.conn().execute(
            "INSERT INTO ui_tokens (id, label, token_hash, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![
                row.id,
                row.label,
                hash_token(&token).to_vec(),
                row.created_at_ms
            ],
        )?;
        Ok((row, token))
    }

    pub fn list_ui_tokens(&self) -> Result<Vec<UiTokenRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, label, created_at_ms, revoked_at_ms FROM ui_tokens ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(UiTokenRow {
                id: r.get(0)?,
                label: r.get(1)?,
                created_at_ms: r.get(2)?,
                revoked: r.get::<_, Option<i64>>(3)?.is_some(),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn revoke_ui_token(&self, label_or_id: &str) -> Result<(), DbError> {
        let n = self.conn().execute(
            "UPDATE ui_tokens SET revoked_at_ms = ?1 WHERE (label = ?2 OR id = ?2) AND revoked_at_ms IS NULL",
            params![now_ms(), label_or_id],
        )?;
        if n == 0 {
            return Err(DbError::NotFound(format!(
                "active ui token '{label_or_id}'"
            )));
        }
        Ok(())
    }

    /// Returns the token's label when valid and not revoked.
    pub fn authenticate_ui(&self, token: &str) -> Result<Option<String>, DbError> {
        if token.is_empty() {
            return Ok(None);
        }
        let want = hash_token(token);
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT label, token_hash FROM ui_tokens WHERE revoked_at_ms IS NULL")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut found = None;
        for row in rows {
            let (label, hash) = row?;
            if hashes_match(&hash, &want) && found.is_none() {
                found = Some(label);
            }
        }
        Ok(found)
    }
}
