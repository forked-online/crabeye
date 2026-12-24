//! Downsampled vitals time series.

use crabeye_proto::{HostVitals, VitalsSample};

use super::{Db, DbError};

impl Db {
    pub fn insert_vitals(&self, _node_id: &str, _v: &HostVitals) -> Result<(), DbError> {
        todo!()
    }
    pub fn query_vitals(&self, _node_id: &str, _from_ms: i64, _to_ms: i64) -> Result<Vec<VitalsSample>, DbError> {
        todo!()
    }
    /// Delete samples older than `before_ms`; returns rows removed.
    pub fn prune_vitals(&self, _before_ms: i64) -> Result<usize, DbError> {
        todo!()
    }
}
