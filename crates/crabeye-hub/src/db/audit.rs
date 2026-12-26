//! Audit log lifecycle: `pending` is written BEFORE dispatch, then finalized.

use crabeye_proto::{
    ActionReport, ActionRequest, ActionStatus, AuditEntry, FirewallChangeOutcome,
    FirewallChangeResolution,
};
use rusqlite::{params, OptionalExtension, Row};

use super::{new_id, now_ms, Db, DbError};

const COLS: &str = "id, created_at_ms, finished_at_ms, actor, node_id, action_type, target_json, reason, status, result_message, result_report_json";

fn from_row(r: &Row<'_>) -> rusqlite::Result<AuditEntry> {
    let target: String = r.get(6)?;
    let status: String = r.get(8)?;
    let bad = |i: usize, e: String| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, e.into())
    };
    Ok(AuditEntry {
        id: r.get(0)?,
        created_at_ms: r.get(1)?,
        finished_at_ms: r.get(2)?,
        actor: r.get(3)?,
        node_id: r.get(4)?,
        action_type: r.get(5)?,
        target: serde_json::from_str(&target).map_err(|e| bad(6, e.to_string()))?,
        reason: r.get(7)?,
        status: ActionStatus::parse(&status).ok_or_else(|| bad(8, format!("status {status}")))?,
        result_message: r.get(9)?,
        report: match r.get::<_, Option<String>>(10)? {
            None => None,
            Some(text) => Some(
                serde_json::from_str::<ActionReport>(&text).map_err(|e| bad(10, e.to_string()))?,
            ),
        },
    })
}

impl Db {
    pub fn audit_create_pending(
        &self,
        actor: &str,
        node_id: &str,
        request: &ActionRequest,
        reason: &str,
    ) -> Result<AuditEntry, DbError> {
        let entry = AuditEntry {
            id: new_id(),
            created_at_ms: now_ms(),
            finished_at_ms: None,
            actor: actor.to_string(),
            node_id: node_id.to_string(),
            action_type: request.action_type(),
            target: request.clone(),
            reason: reason.to_string(),
            status: ActionStatus::Pending,
            result_message: None,
            report: None,
        };
        self.conn().execute(
            &format!("INSERT INTO audit_log ({COLS}) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL)"),
            params![
                entry.id,
                entry.created_at_ms,
                entry.actor,
                entry.node_id,
                entry.action_type,
                serde_json::to_string(request)?,
                entry.reason,
                entry.status.as_str()
            ],
        )?;
        Ok(entry)
    }

    /// Finalize a pending entry exactly once.
    pub fn audit_finalize(
        &self,
        id: &str,
        status: ActionStatus,
        message: &str,
        finished_at_ms: i64,
    ) -> Result<AuditEntry, DbError> {
        self.audit_finalize_with_report(id, status, message, finished_at_ms, None)
    }

    /// Finalize a pending entry exactly once, with the agent's structured report.
    pub fn audit_finalize_with_report(
        &self,
        id: &str,
        status: ActionStatus,
        message: &str,
        finished_at_ms: i64,
        report: Option<&ActionReport>,
    ) -> Result<AuditEntry, DbError> {
        if status == ActionStatus::Pending {
            return Err(DbError::Conflict("cannot finalize as pending".into()));
        }
        let report_json = report.map(serde_json::to_string).transpose()?;
        let n = self.conn().execute(
            "UPDATE audit_log SET status = ?2, result_message = ?3, finished_at_ms = ?4,
                 result_report_json = ?5
             WHERE id = ?1 AND status = 'pending'",
            params![id, status.as_str(), message, finished_at_ms, report_json],
        )?;
        if n == 0 {
            return Err(DbError::Conflict(format!(
                "audit entry {id} is missing or already finalized"
            )));
        }
        self.audit_get(id)?
            .ok_or_else(|| DbError::NotFound(id.to_string()))
    }

    /// Keep a pending entry pending but store the agent's report (a firewall
    /// change waiting for confirmation). A finalized entry is left as it is.
    pub fn audit_attach_report(&self, id: &str, report: &ActionReport) -> Result<AuditEntry, DbError> {
        let report_json = serde_json::to_string(report)?;
        self.conn().execute(
            "UPDATE audit_log SET result_report_json = ?2 WHERE id = ?1 AND status = 'pending'",
            params![id, report_json],
        )?;
        self.audit_get(id)?
            .ok_or_else(|| DbError::NotFound(id.to_string()))
    }

    /// Finalize the rows a stopped or crashed hub left `pending` (R4-L1: at
    /// startup no action task of this process can own them) as `failed` with
    /// `message`. Returns how many rows it changed.
    ///
    /// Firewall change rows (`ActionRequest::FirewallChange`) are not the
    /// hub's: the agent's dead-man's switch owns them and the agent re-sends
    /// their `FirewallResolved` after every reconnect, so a row created after
    /// `firewall_horizon_ms` stays pending for that resolution. An older one
    /// (no confirmation window is that long) is failed with
    /// `firewall_message`; a resolution that still arrives replaces it.
    pub fn audit_fail_stranded(
        &self,
        message: &str,
        finished_at_ms: i64,
        firewall_message: &str,
        firewall_horizon_ms: i64,
    ) -> Result<usize, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let rows: Vec<(String, String, i64)> = {
            let mut stmt =
                tx.prepare("SELECT id, target_json, created_at_ms FROM audit_log WHERE status = 'pending'")?;
            let it = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            it.collect::<Result<_, _>>()?
        };
        let mut changed = 0;
        for (id, target, created) in rows {
            let firewall_change = matches!(
                serde_json::from_str::<ActionRequest>(&target),
                Ok(ActionRequest::FirewallChange { .. })
            );
            let text = if !firewall_change {
                message
            } else if created < firewall_horizon_ms {
                firewall_message
            } else {
                continue;
            };
            changed += tx.execute(
                "UPDATE audit_log SET status = ?2, result_message = ?3, finished_at_ms = ?4
                 WHERE id = ?1 AND status = 'pending'",
                params![id, ActionStatus::Failed.as_str(), text, finished_at_ms],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Record a firewall change's resolution on its row (P3-M1, G2-L1). A
    /// `pending` row is finalized. A row the hub could only fail
    /// provisionally (timeout, startup sweep, agent disconnected, outcome
    /// unknown: `failed` without a resolution report) or one whose resolution
    /// said `rollback_failed` is replaced by a later resolution, keeping the
    /// earlier message. Anything else (a denial, a final resolution, another
    /// node's row, not a firewall change) is a `Conflict`.
    pub fn audit_resolve_firewall_change(
        &self,
        id: &str,
        node_id: &str,
        resolution: &FirewallChangeResolution,
    ) -> Result<AuditEntry, DbError> {
        let Some(row) = self.audit_get(id)? else {
            return Err(DbError::NotFound(id.to_string()));
        };
        if row.node_id != node_id {
            return Err(DbError::Conflict(format!("audit entry {id} belongs to another node")));
        }
        if !matches!(row.target, ActionRequest::FirewallChange { .. }) {
            return Err(DbError::Conflict(format!("audit entry {id} is not a firewall change")));
        }
        let provisional = row.status == ActionStatus::Failed
            && !matches!(row.report, Some(ActionReport::FirewallResolution(_)));
        let failed_rollback = row.status == ActionStatus::Failed
            && resolution.outcome != FirewallChangeOutcome::RollbackFailed
            && matches!(&row.report, Some(ActionReport::FirewallResolution(r)) if r.outcome == FirewallChangeOutcome::RollbackFailed);
        let message = match (&row.result_message, row.status) {
            (Some(earlier), ActionStatus::Failed) if provisional || failed_rollback => {
                format!("{} (earlier: {earlier})", resolution.message)
            }
            _ => resolution.message.clone(),
        };
        if row.status != ActionStatus::Pending && !provisional && !failed_rollback {
            return Err(DbError::Conflict(format!("audit entry {id} is already final")));
        }
        let report = serde_json::to_string(&ActionReport::FirewallResolution(resolution.clone()))?;
        let n = self.conn().execute(
            "UPDATE audit_log SET status = ?2, result_message = ?3, finished_at_ms = ?4,
                 result_report_json = ?5
             WHERE id = ?1 AND status = ?6",
            params![
                id,
                resolution.outcome.status().as_str(),
                message,
                resolution.finished_at_ms,
                report,
                row.status.as_str()
            ],
        )?;
        if n == 0 {
            return Err(DbError::Conflict(format!("audit entry {id} changed meanwhile")));
        }
        self.audit_get(id)?
            .ok_or_else(|| DbError::NotFound(id.to_string()))
    }

    pub fn audit_get(&self, id: &str) -> Result<Option<AuditEntry>, DbError> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLS} FROM audit_log WHERE id = ?1"),
                [id],
                from_row,
            )
            .optional()?)
    }

    /// Newest first.
    pub fn audit_list(&self, limit: usize) -> Result<Vec<AuditEntry>, DbError> {
        let limit = i64::try_from(limit.min(1000)).unwrap_or(1000);
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS} FROM audit_log ORDER BY created_at_ms DESC, rowid DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([limit], from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
