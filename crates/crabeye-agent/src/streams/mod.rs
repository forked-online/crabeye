//! On-demand topics (P2-M4 red: API only, nothing implemented yet).

pub mod batcher;
pub mod ring;

use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, BoxStream};
use futures_util::StreamExt;
use tokio::sync::mpsc;

use crabeye_proto::{AgentMessage, LogLine, LogSource, StreamTopic, UnitRef};

use crate::docker::DockerModule;
use crate::systemd::SystemdModule;

pub const STREAM_LANE_CAPACITY: usize = 8;
pub const DOCKER_SNAPSHOT_MIN_GAP: Duration = Duration::from_millis(250);
pub const STATS_EVERY: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEvent {
    Line(LogLine),
    Error(String),
}

#[derive(Clone)]
pub struct Lanes {
    pub out: mpsc::UnboundedSender<AgentMessage>,
    pub stream: mpsc::Sender<AgentMessage>,
}

pub struct StreamContext {
    pub systemd: Option<Arc<SystemdModule>>,
    pub docker: Option<Arc<DockerModule>>,
    pub journalctl: OsString,
    pub agent_uid: u32,
    pub batch_interval: Duration,
    pub batch_max_bytes: usize,
    pub ring_max_lines: usize,
    pub ring_max_bytes: usize,
    pub stats_every: Duration,
}

impl StreamContext {
    pub fn new(systemd: Option<Arc<SystemdModule>>, docker: Option<Arc<DockerModule>>) -> Self {
        Self {
            systemd,
            docker,
            journalctl: OsString::from("journalctl"),
            agent_uid: 0,
            batch_interval: Duration::from_millis(100),
            batch_max_bytes: 65536,
            ring_max_lines: 2000,
            ring_max_bytes: 1 << 20,
            stats_every: STATS_EVERY,
        }
    }
}

pub struct TopicManager {
    _ctx: Arc<StreamContext>,
    _lanes: Lanes,
}

impl TopicManager {
    pub fn new(ctx: Arc<StreamContext>, lanes: Lanes) -> Self {
        Self {
            _ctx: ctx,
            _lanes: lanes,
        }
    }

    pub fn set(&mut self, _topic: StreamTopic, _enabled: bool) {}

    pub fn active(&self) -> Vec<StreamTopic> {
        Vec::new()
    }
}

pub async fn pump_logs(
    _ctx: &StreamContext,
    _source: LogSource,
    _producer: BoxStream<'static, LogEvent>,
    _lanes: Lanes,
) {
}

pub fn journal_log_stream(_ctx: &StreamContext, _unit: &UnitRef) -> BoxStream<'static, LogEvent> {
    stream::empty().boxed()
}

#[derive(Debug, Clone, Copy)]
pub enum LineParser {
    Journal,
    Plain,
}

pub fn spawn_log_command(
    _program: OsString,
    _argv: Vec<String>,
    _parser: LineParser,
) -> BoxStream<'static, LogEvent> {
    stream::empty().boxed()
}
