//! Node registry, per-node agent tokens and UI bearer tokens.

use crabeye_proto::{HostInfo, NodeCapabilities};

use super::{Db, DbError};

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

impl Db {
    pub fn create_node(&self, _name: &str) -> Result<(NodeRow, String), DbError> {
        todo!()
    }
    pub fn list_nodes(&self) -> Result<Vec<NodeRow>, DbError> {
        todo!()
    }
    pub fn get_node(&self, _id: &str) -> Result<Option<NodeRow>, DbError> {
        todo!()
    }
    pub fn revoke_node(&self, _name_or_id: &str) -> Result<(), DbError> {
        todo!()
    }
    pub fn authenticate_agent(&self, _token: &str) -> Result<Option<NodeRow>, DbError> {
        todo!()
    }
    pub fn record_hello(&self, _id: &str, _info: &HostInfo, _caps: &NodeCapabilities, _now_ms: i64) -> Result<(), DbError> {
        todo!()
    }
    pub fn set_online(&self, _id: &str, _online: bool, _now_ms: i64) -> Result<(), DbError> {
        todo!()
    }
    pub fn mark_all_offline(&self) -> Result<(), DbError> {
        todo!()
    }
    pub fn create_ui_token(&self, _label: &str) -> Result<(UiTokenRow, String), DbError> {
        todo!()
    }
    pub fn list_ui_tokens(&self) -> Result<Vec<UiTokenRow>, DbError> {
        todo!()
    }
    pub fn revoke_ui_token(&self, _label_or_id: &str) -> Result<(), DbError> {
        todo!()
    }
    /// Returns the token's label when valid and not revoked.
    pub fn authenticate_ui(&self, _token: &str) -> Result<Option<String>, DbError> {
        todo!()
    }
}
