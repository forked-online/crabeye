//! Phase 4 Docker reclaim: the `/system/df` breakdown and the audited
//! `DockerPrune` action. Volumes are shown read-only and are NEVER pruned:
//! there is no volume target, and the agent's Engine allowlist has no volume
//! removal or volume prune call.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;
use crate::docker::{ContainerId, ContainerState};
use crate::protocol::{ActionStatus, StackMember, StackMemberFailure};

/// `/system/df` is re-read at most this often while the Storage topic is on
/// (computing volume sizes makes the Engine walk volume directories), and
/// right after a prune.
pub const DOCKER_DF_INTERVAL_MS: u64 = 60_000;

/// Most stopped containers listed as prune candidates.
pub const MAX_PRUNE_CANDIDATES: usize = 200;

/// How long the hub waits for a `DockerPrune` verdict (build cache pruning
/// can take a while on a big builder).
pub const DOCKER_PRUNE_WAIT_MS: u64 = 120_000;

/// One `/system/df` category.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DockerDfCategory {
    pub count: u64,
    /// In use: images with containers, running containers, volumes with
    /// references, build cache records in use.
    pub active: u64,
    pub size_bytes: u64,
    /// Computed like `docker system df` (images not used by any container,
    /// containers not running, volumes without references, build cache not
    /// in use and not shared). NOT what `DockerPrune` removes: see
    /// [`DockerDiskUsage::dangling_images_bytes`] and the candidates.
    pub reclaimable_bytes: u64,
}

/// A stopped container a `StoppedContainers` prune would remove, or keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DockerPruneCandidate {
    pub id: ContainerId,
    /// Docker's own name, without the leading `/`.
    pub name: String,
    pub image: String,
    /// `exited`, `created` or `dead` (only these are removed).
    pub state: ContainerState,
    /// Writable layer size (`SizeRw`), when df reported it.
    pub size_rw_bytes: Option<u64>,
    /// Set when the container is kept (crabeye-*, the label, the agent's
    /// `extra_protected_containers`).
    pub protected_reason: Option<String>,
}

/// The Docker part of a [`crate::storage::StorageSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DockerDiskUsage {
    /// When `/system/df` was read.
    pub ts_unix_ms: i64,
    pub state: ModuleState,
    pub detail: Option<String>,
    pub images: DockerDfCategory,
    pub containers: DockerDfCategory,
    /// Shown for visibility only: Crabeye never prunes or removes volumes.
    pub volumes: DockerDfCategory,
    pub build_cache: DockerDfCategory,
    /// Untagged images not used by any container: what `DanglingImages` removes.
    pub dangling_images: u64,
    pub dangling_images_bytes: u64,
    /// Stopped containers, protected ones included (with the reason they stay).
    pub stopped_containers: Vec<DockerPruneCandidate>,
    pub candidates_truncated: bool,
}

/// What a prune may remove. There is deliberately no volume target and no
/// "all unused images" target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum DockerPruneTarget {
    /// Exited/created/dead containers that are not protected, removed one by
    /// one after a fresh inspect (`DELETE /containers/{id}?force=false&v=false`).
    StoppedContainers,
    /// `POST /images/prune?filters={"dangling":["true"]}`: untagged images no
    /// container uses (the Engine never removes an image a container uses).
    DanglingImages,
    /// `POST /build/prune?all=true`: build cache records not in use.
    BuildCache,
}

impl DockerPruneTarget {
    /// Every target in the order the agent runs them (containers first, so
    /// images only they held become dangling before the image prune).
    pub const ALL: [DockerPruneTarget; 3] = [
        DockerPruneTarget::StoppedContainers,
        DockerPruneTarget::DanglingImages,
        DockerPruneTarget::BuildCache,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DockerPruneTarget::StoppedContainers => "stopped_containers",
            DockerPruneTarget::DanglingImages => "dangling_images",
            DockerPruneTarget::BuildCache => "build_cache",
        }
    }
}

/// Why a target list was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneTargetsError(pub String);

impl std::fmt::Display for PruneTargetsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PruneTargetsError {}

/// A request's targets: at least one, each at most once. Returns them in the
/// run order of [`DockerPruneTarget::ALL`].
pub fn validate_prune_targets(
    targets: &[DockerPruneTarget],
) -> Result<Vec<DockerPruneTarget>, PruneTargetsError> {
    if targets.is_empty() {
        return Err(PruneTargetsError("a prune needs at least one target".into()));
    }
    for (i, t) in targets.iter().enumerate() {
        if targets[..i].contains(t) {
            return Err(PruneTargetsError(format!("target {} is listed twice", t.as_str())));
        }
    }
    Ok(DockerPruneTarget::ALL
        .into_iter()
        .filter(|t| targets.contains(t))
        .collect())
}

/// serde `deserialize_with` for `ActionRequest::DockerPrune { targets }`:
/// refuses an empty list and duplicates (the order is kept as sent).
pub(crate) fn de_prune_targets<'de, D>(d: D) -> Result<Vec<DockerPruneTarget>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let targets = Vec::<DockerPruneTarget>::deserialize(d)?;
    validate_prune_targets(&targets).map_err(serde::de::Error::custom)?;
    Ok(targets)
}

/// A target that failed as a whole (the Engine refused the image or build prune).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PruneTargetError {
    pub target: DockerPruneTarget,
    pub error: String,
}

/// What a `DockerPrune` did (on the verdict and the audit row).
///
/// Status rule: any container failure or target error -> `failed`, else
/// `succeeded` (also when nothing needed removing, and when every stopped
/// container was protected: keeping them is the point).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DockerPruneReport {
    /// The targets as run, in run order.
    pub targets: Vec<DockerPruneTarget>,
    pub removed_containers: Vec<StackMember>,
    pub skipped_protected: Vec<StackMember>,
    /// Running/paused/restarting at the fresh inspect, or the Engine answered
    /// 409 (it started meanwhile): kept.
    pub skipped_not_stopped: Vec<StackMember>,
    pub failed: Vec<StackMemberFailure>,
    /// Sum of the removed containers' `SizeRw` (from the fresh inspect).
    pub containers_reclaimed_bytes: u64,
    pub images_deleted: u64,
    pub images_reclaimed_bytes: u64,
    pub build_cache_records_deleted: u64,
    pub build_cache_reclaimed_bytes: u64,
    pub target_errors: Vec<PruneTargetError>,
}

impl DockerPruneReport {
    pub fn status(&self) -> ActionStatus {
        if self.failed.is_empty() && self.target_errors.is_empty() {
            ActionStatus::Succeeded
        } else {
            ActionStatus::Failed
        }
    }

    /// Saturating sum of every reclaimed byte count.
    pub fn total_reclaimed_bytes(&self) -> u64 {
        self.containers_reclaimed_bytes
            .saturating_add(self.images_reclaimed_bytes)
            .saturating_add(self.build_cache_reclaimed_bytes)
    }

    /// One line for the audit message, e.g. `reclaimed 1.5 GiB: removed 1
    /// stopped container (old-migration); deleted 2 dangling images (512.0 MiB);
    /// deleted 7 build cache records (1.0 GiB); kept protected: crabeye-backup;
    /// volumes are never pruned`.
    pub fn summary(&self) -> String {
        let names = |members: &[StackMember]| {
            members
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let plural = |n: u64, one: &str, many: &str| if n == 1 { one.to_string() } else { many.to_string() };
        let mut text = format!("reclaimed {}", human_bytes(self.total_reclaimed_bytes()));
        let mut done = Vec::new();
        if self.targets.contains(&DockerPruneTarget::StoppedContainers) {
            let n = self.removed_containers.len() as u64;
            let mut t = format!("removed {n} stopped {}", plural(n, "container", "containers"));
            if n > 0 {
                t.push_str(&format!(" ({})", names(&self.removed_containers)));
            }
            done.push(t);
        }
        if self.targets.contains(&DockerPruneTarget::DanglingImages) {
            let n = self.images_deleted;
            done.push(format!(
                "deleted {n} dangling {} ({})",
                plural(n, "image", "images"),
                human_bytes(self.images_reclaimed_bytes)
            ));
        }
        if self.targets.contains(&DockerPruneTarget::BuildCache) {
            let n = self.build_cache_records_deleted;
            done.push(format!(
                "deleted {n} build cache {} ({})",
                plural(n, "record", "records"),
                human_bytes(self.build_cache_reclaimed_bytes)
            ));
        }
        if !done.is_empty() {
            text.push_str(": ");
            text.push_str(&done.join("; "));
        }
        if !self.skipped_protected.is_empty() {
            text.push_str(&format!("; kept protected: {}", names(&self.skipped_protected)));
        }
        if !self.skipped_not_stopped.is_empty() {
            text.push_str(&format!("; kept (running again): {}", names(&self.skipped_not_stopped)));
        }
        if !self.failed.is_empty() {
            let failed = self
                .failed
                .iter()
                .map(|f| format!("{} ({})", f.name, f.error))
                .collect::<Vec<_>>()
                .join(", ");
            text.push_str(&format!("; failed: {failed}"));
        }
        for e in &self.target_errors {
            text.push_str(&format!("; {}: {}", e.target.as_str(), e.error));
        }
        text.push_str("; volumes are never pruned");
        text
    }
}

/// `1536` -> `1.5 KiB`; IEC units, one decimal from KiB up, `B` below.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str) -> StackMember {
        StackMember {
            id: ContainerId::parse(&format!("{:0>64}", name.len())).expect("id"),
            name: name.into(),
        }
    }

    #[test]
    fn targets_have_stable_wire_names_and_no_volume_target() {
        let all: Vec<String> = DockerPruneTarget::ALL
            .iter()
            .map(|t| serde_json::to_string(t).expect("ser"))
            .collect();
        assert_eq!(all, [r#""stopped_containers""#, r#""dangling_images""#, r#""build_cache""#]);
        for t in DockerPruneTarget::ALL {
            assert_eq!(serde_json::to_string(&t).expect("ser"), format!("\"{}\"", t.as_str()));
        }
        for bad in [r#""volumes""#, r#""dangling_volumes""#, r#""unused_images""#, r#""all""#, r#""networks""#] {
            assert!(serde_json::from_str::<DockerPruneTarget>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn target_lists_are_validated_and_ordered() {
        use DockerPruneTarget::*;
        assert_eq!(
            validate_prune_targets(&[BuildCache, StoppedContainers]).expect("ok"),
            vec![StoppedContainers, BuildCache]
        );
        assert_eq!(validate_prune_targets(&DockerPruneTarget::ALL).expect("ok"), DockerPruneTarget::ALL.to_vec());
        assert!(validate_prune_targets(&[]).is_err(), "empty");
        assert!(validate_prune_targets(&[DanglingImages, DanglingImages]).is_err(), "duplicate");
    }

    #[test]
    fn report_status_rule() {
        let mut r = DockerPruneReport {
            targets: DockerPruneTarget::ALL.to_vec(),
            ..Default::default()
        };
        assert_eq!(r.status(), ActionStatus::Succeeded, "nothing to do still succeeds");
        r.skipped_protected.push(member("crabeye-backup"));
        assert_eq!(r.status(), ActionStatus::Succeeded, "keeping protected containers is the point");
        r.skipped_not_stopped.push(member("web"));
        assert_eq!(r.status(), ActionStatus::Succeeded);
        r.target_errors.push(PruneTargetError {
            target: DockerPruneTarget::BuildCache,
            error: "engine returned 500".into(),
        });
        assert_eq!(r.status(), ActionStatus::Failed);
        r.target_errors.clear();
        r.failed.push(StackMemberFailure {
            id: member("old").id,
            name: "old".into(),
            error: "engine returned 500".into(),
        });
        assert_eq!(r.status(), ActionStatus::Failed);
    }

    #[test]
    fn report_totals_saturate() {
        let r = DockerPruneReport {
            containers_reclaimed_bytes: u64::MAX,
            images_reclaimed_bytes: 5,
            build_cache_reclaimed_bytes: 7,
            ..Default::default()
        };
        assert_eq!(r.total_reclaimed_bytes(), u64::MAX);
        let r = DockerPruneReport {
            containers_reclaimed_bytes: 1,
            images_reclaimed_bytes: 2,
            build_cache_reclaimed_bytes: 3,
            ..Default::default()
        };
        assert_eq!(r.total_reclaimed_bytes(), 6);
    }

    #[test]
    fn report_summary_names_what_was_removed_and_kept() {
        let r = DockerPruneReport {
            targets: DockerPruneTarget::ALL.to_vec(),
            removed_containers: vec![member("old-migration")],
            skipped_protected: vec![member("crabeye-backup"), member("db-snapshot")],
            containers_reclaimed_bytes: 512 * 1024 * 1024,
            images_deleted: 2,
            images_reclaimed_bytes: 512 * 1024 * 1024,
            build_cache_records_deleted: 7,
            build_cache_reclaimed_bytes: 512 * 1024 * 1024,
            ..Default::default()
        };
        let s = r.summary();
        assert!(s.starts_with("reclaimed 1.5 GiB"), "{s}");
        assert!(s.contains("removed 1 stopped container (old-migration)"), "{s}");
        assert!(s.contains("2 dangling images"), "{s}");
        assert!(s.contains("7 build cache records"), "{s}");
        assert!(s.contains("kept protected: crabeye-backup, db-snapshot"), "{s}");
        assert!(s.ends_with("volumes are never pruned"), "{s}");

        let nothing = DockerPruneReport {
            targets: vec![DockerPruneTarget::DanglingImages],
            ..Default::default()
        };
        let s = nothing.summary();
        assert!(s.starts_with("reclaimed 0 B"), "{s}");
        assert!(s.contains("volumes are never pruned"), "{s}");

        let failed = DockerPruneReport {
            targets: vec![DockerPruneTarget::StoppedContainers],
            failed: vec![StackMemberFailure {
                id: member("x").id,
                name: "x".into(),
                error: "boom".into(),
            }],
            target_errors: vec![PruneTargetError {
                target: DockerPruneTarget::BuildCache,
                error: "engine returned 500".into(),
            }],
            ..Default::default()
        };
        let s = failed.summary();
        assert!(s.contains("failed: x (boom)"), "{s}");
        assert!(s.contains("build_cache: engine returned 500"), "{s}");
    }

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024 / 2), "1.5 GiB");
        assert_eq!(human_bytes(2 << 40), "2.0 TiB");
        assert_eq!(human_bytes(u64::MAX), "16.0 EiB");
    }
}
