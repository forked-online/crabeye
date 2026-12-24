//! Audit log lifecycle: `pending` is written BEFORE dispatch, then finalized.

use crabeye_proto::{ActionRequest, ActionStatus, AuditEntry};

use super::{Db, DbError};

impl Db {
    pub fn audit_create_pending(&self, _actor: &str, _node_id: &str, _request: &ActionRequest, _reason: &str) -> Result<AuditEntry, DbError> {
        todo!()
    }
    pub fn audit_finalize(&self, _id: &str, _status: ActionStatus, _message: &str, _finished_at_ms: i64) -> Result<AuditEntry, DbError> {
        todo!()
    }
    pub fn audit_get(&self, _id: &str) -> Result<Option<AuditEntry>, DbError> {
        todo!()
    }
    /// Newest first.
    pub fn audit_list(&self, _limit: usize) -> Result<Vec<AuditEntry>, DbError> {
        todo!()
    }
}
