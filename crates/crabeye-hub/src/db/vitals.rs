//! Downsampled vitals time series.

use crabeye_proto::{HostVitals, VitalsSample};
use rusqlite::params;

use super::{Db, DbError};

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

impl Db {
    pub fn insert_vitals(&self, node_id: &str, v: &HostVitals) -> Result<(), DbError> {
        self.conn().execute(
            "INSERT OR REPLACE INTO vitals_samples
               (node_id, ts_ms, cpu_pct, load_1m, mem_used_bytes, mem_total_bytes, swap_used_bytes, uptime_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                node_id,
                v.ts_unix_ms,
                f64::from(v.cpu_pct),
                f64::from(v.load_1m),
                to_i64(v.mem_used_bytes),
                to_i64(v.mem_total_bytes),
                to_i64(v.swap_used_bytes),
                to_i64(v.uptime_secs)
            ],
        )?;
        Ok(())
    }

    pub fn query_vitals(
        &self,
        node_id: &str,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<VitalsSample>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT ts_ms, cpu_pct, load_1m, mem_used_bytes, mem_total_bytes, swap_used_bytes, uptime_secs
             FROM vitals_samples WHERE node_id = ?1 AND ts_ms >= ?2 AND ts_ms <= ?3
             ORDER BY ts_ms LIMIT 10000",
        )?;
        let rows = stmt.query_map(params![node_id, from_ms, to_ms], |r| {
            Ok(VitalsSample {
                ts_ms: r.get(0)?,
                cpu_pct: r.get::<_, f64>(1)? as f32,
                load_1m: r.get::<_, f64>(2)? as f32,
                mem_used_bytes: to_u64(r.get(3)?),
                mem_total_bytes: to_u64(r.get(4)?),
                swap_used_bytes: to_u64(r.get(5)?),
                uptime_secs: to_u64(r.get(6)?),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Delete samples older than `before_ms`; returns rows removed.
    pub fn prune_vitals(&self, before_ms: i64) -> Result<usize, DbError> {
        Ok(self
            .conn()
            .execute("DELETE FROM vitals_samples WHERE ts_ms < ?1", [before_ms])?)
    }
}
