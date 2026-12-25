//! Engine rows -> contract types, Compose grouping, stats and log helpers.
//! P2-M3 red: types only, the mapping is not implemented yet.

use std::collections::HashMap;

use crabeye_proto::{ComposeStack, ContainerPort, DockerContainerInfo};

/// One `GET /containers/json` row, reduced to what Crabeye uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawContainer {
    pub id: String,
    /// First name, without the leading `/`.
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub created_secs: i64,
    pub labels: HashMap<String, String>,
    pub ports: Vec<RawPort>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawPort {
    pub private_port: u16,
    pub public_port: Option<u16>,
    pub ip: Option<String>,
    pub proto: String,
}

/// One `GET /containers/{id}/json`, reduced.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawInspect {
    pub id: String,
    /// Without the leading `/`.
    pub name: String,
    pub state: String,
    pub pid: Option<u32>,
    pub restart_count: u32,
    pub health: Option<String>,
    pub labels: HashMap<String, String>,
}

pub fn bare_name(name: &str) -> String {
    name.to_string()
}

pub fn container_protection(
    _name: &str,
    _labels: &HashMap<String, String>,
    _extra: &[String],
) -> Option<String> {
    None
}

pub fn ports(_raw: &[RawPort]) -> Vec<ContainerPort> {
    Vec::new()
}

pub fn to_info(
    _c: &RawContainer,
    _inspect: Option<&RawInspect>,
    _extra: &[String],
) -> Option<DockerContainerInfo> {
    None
}

pub fn group_stacks(_containers: &[DockerContainerInfo]) -> Vec<ComposeStack> {
    Vec::new()
}

pub fn cpu_percent(_total: u64, _pre_total: u64, _system: u64, _pre_system: u64, _online_cpus: u32) -> f32 {
    -1.0
}

pub fn split_timestamp(line: &str) -> (Option<i64>, &str) {
    (None, line)
}

pub fn parse_rfc3339_ms(_s: &str) -> Option<i64> {
    None
}

#[derive(Debug, Default)]
pub struct LineSplitter {
    _pending: Vec<u8>,
}

impl LineSplitter {
    pub fn push(&mut self, _chunk: &[u8]) -> Vec<String> {
        Vec::new()
    }

    pub fn finish(&mut self) -> Option<String> {
        None
    }
}
