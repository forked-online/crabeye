//! On-demand topics started and stopped by the hub's `SetStream`: unit lists,
//! Docker snapshots, logs (journalctl / Docker) and container stats.
//!
//! Backpressure: log lines go into a bounded [`ring::LogRing`] (drop oldest,
//! cumulative `dropped_lines`); a 100 ms batcher sends at most one
//! `LogBatch` of at most 64 KiB per tick, and only when the bounded stream
//! lane has room. Snapshots use the ordinary (unbounded) lane.

pub mod batcher;
pub mod ring;

use std::collections::HashMap;
use std::ffi::OsString;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, BoxStream};
use futures_util::StreamExt;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crabeye_proto::{
    AgentMessage, ContainerId, ContainerStats, LogLine, LogSource, LogStream, StreamTopic,
    UnitRef, LOG_BATCH_INTERVAL_MS, LOG_BATCH_MAX_BYTES, LOG_INITIAL_TAIL_LINES,
    LOG_RING_MAX_BYTES, LOG_RING_MAX_LINES,
};

use crate::actions::now_unix_ms;
use crate::docker::model::{cpu_percent, split_timestamp, LineSplitter};
use crate::docker::DockerModule;
use crate::systemd::journal::{journal_args, journal_failure_message, parse_journal_line};
use crate::systemd::watch::{debounced, RESYNC_EVERY, UNIT_SNAPSHOT_MIN_GAP};
use crate::systemd::SystemdModule;

/// Capacity of the bounded lane for log and stats frames.
pub const STREAM_LANE_CAPACITY: usize = 8;
/// Docker events are coalesced to one snapshot per this gap.
pub const DOCKER_SNAPSHOT_MIN_GAP: Duration = Duration::from_millis(250);
/// One stats sample forwarded per this gap (Docker sends about 1/s).
pub const STATS_EVERY: Duration = Duration::from_secs(2);

/// What a log producer yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEvent {
    Line(LogLine),
    /// The producer failed; the stream ends after this.
    Error(String),
}

/// Outbound lanes of one hub session.
#[derive(Clone)]
pub struct Lanes {
    /// Snapshots, errors, results: never dropped.
    pub out: mpsc::UnboundedSender<AgentMessage>,
    /// Log batches and stats: bounded; a full lane means "skip this tick".
    pub stream: mpsc::Sender<AgentMessage>,
}

/// Modules and knobs the topic tasks use.
pub struct StreamContext {
    pub systemd: Option<Arc<SystemdModule>>,
    pub docker: Option<Arc<DockerModule>>,
    /// The journalctl program (`journalctl`, found on `PATH`).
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
            agent_uid: systemd
                .as_ref()
                .map_or_else(|| nix::unistd::geteuid().as_raw(), |s| s.settings().agent_uid),
            systemd,
            docker,
            journalctl: OsString::from(crate::systemd::journal::JOURNALCTL),
            batch_interval: Duration::from_millis(LOG_BATCH_INTERVAL_MS),
            batch_max_bytes: LOG_BATCH_MAX_BYTES,
            ring_max_lines: LOG_RING_MAX_LINES,
            ring_max_bytes: LOG_RING_MAX_BYTES,
            stats_every: STATS_EVERY,
        }
    }
}

/// The running topics of one session. Dropping it stops every topic (and
/// kills any journalctl child).
pub struct TopicManager {
    ctx: Arc<StreamContext>,
    lanes: Lanes,
    tasks: HashMap<StreamTopic, JoinHandle<()>>,
}

impl Drop for TopicManager {
    fn drop(&mut self) {
        for (_, t) in self.tasks.drain() {
            t.abort();
        }
    }
}

impl TopicManager {
    pub fn new(ctx: Arc<StreamContext>, lanes: Lanes) -> Self {
        Self {
            ctx,
            lanes,
            tasks: HashMap::new(),
        }
    }

    /// Start (idempotent) or stop a topic.
    pub fn set(&mut self, topic: StreamTopic, enabled: bool) {
        self.tasks.retain(|_, t| !t.is_finished());
        if !enabled {
            if let Some(t) = self.tasks.remove(&topic) {
                t.abort();
            }
            return;
        }
        if self.tasks.contains_key(&topic) {
            return;
        }
        let task = tokio::spawn(run_topic(self.ctx.clone(), self.lanes.clone(), topic.clone()));
        self.tasks.insert(topic, task);
    }

    /// Topics whose task is still running.
    pub fn active(&self) -> Vec<StreamTopic> {
        self.tasks
            .iter()
            .filter(|(_, t)| !t.is_finished())
            .map(|(k, _)| k.clone())
            .collect()
    }
}

async fn run_topic(ctx: Arc<StreamContext>, lanes: Lanes, topic: StreamTopic) {
    match topic.clone() {
        StreamTopic::SystemdUnits => {
            let Some(m) = ctx.systemd.clone() else {
                stream_error(&lanes, topic, "systemd is not available on this agent");
                return;
            };
            let changes = m.change_stream().await;
            let out = lanes.out.clone();
            debounced(changes, UNIT_SNAPSHOT_MIN_GAP, RESYNC_EVERY, move || {
                let m = m.clone();
                let out = out.clone();
                async move {
                    let _ = out.send(AgentMessage::SystemdUnits(m.snapshot().await));
                }
            })
            .await;
        }
        StreamTopic::Docker => {
            let Some(m) = ctx.docker.clone() else {
                stream_error(&lanes, topic, "Docker is not available on this agent");
                return;
            };
            let changes = m.change_stream().await;
            let out = lanes.out.clone();
            debounced(changes, DOCKER_SNAPSHOT_MIN_GAP, RESYNC_EVERY, move || {
                let m = m.clone();
                let out = out.clone();
                async move {
                    let _ = out.send(AgentMessage::DockerSnapshot(m.snapshot().await));
                }
            })
            .await;
        }
        StreamTopic::Logs { source } => {
            let producer = match &source {
                LogSource::Unit { unit } => journal_log_stream(&ctx, unit),
                LogSource::Container { id } => match ctx.docker.as_ref() {
                    Some(d) => docker_log_stream(d, id).await,
                    None => error_stream("Docker is not available on this agent"),
                },
            };
            pump_logs(&ctx, source, producer, lanes).await;
        }
        StreamTopic::ContainerStats { id } => {
            let Some(d) = ctx.docker.clone() else {
                stream_error(&lanes, topic, "Docker is not available on this agent");
                return;
            };
            run_stats(&ctx, &d, id, lanes).await;
        }
    }
}

fn stream_error(lanes: &Lanes, topic: StreamTopic, message: impl Into<String>) {
    let _ = lanes.out.send(AgentMessage::StreamError {
        topic,
        message: message.into(),
    });
}

fn error_stream(message: &str) -> BoxStream<'static, LogEvent> {
    stream::iter([LogEvent::Error(message.to_string())]).boxed()
}

/// Ring + 100 ms batcher between a producer and the bounded lane. Returns when
/// the producer ends and every line has been sent (or the lane closed).
pub async fn pump_logs(
    ctx: &StreamContext,
    source: LogSource,
    mut producer: BoxStream<'static, LogEvent>,
    lanes: Lanes,
) {
    let mut ring = ring::LogRing::new(ctx.ring_max_lines, ctx.ring_max_bytes);
    let mut batcher = batcher::Batcher::new(source.clone(), ctx.batch_max_bytes);
    let mut tick = tokio::time::interval(ctx.batch_interval);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // The first tick is immediate; skip it so the first batch (the initial
    // tail) leaves one interval after the stream starts, in one piece.
    tick.tick().await;
    let mut ended = false;
    loop {
        tokio::select! {
            ev = producer.next(), if !ended => match ev {
                Some(LogEvent::Line(l)) => ring.push(l),
                Some(LogEvent::Error(message)) => {
                    stream_error(&lanes, StreamTopic::Logs { source: source.clone() }, message);
                    ended = true;
                }
                None => ended = true,
            },
            _ = tick.tick() => {
                if lanes.stream.is_closed() {
                    return;
                }
                // A full lane sends nothing this tick: lines wait (and age out).
                if lanes.stream.capacity() > 0 {
                    if let Some(frame) = batcher.next_frame(&mut ring) {
                        if lanes.stream.try_send(frame).is_err() {
                            tracing::debug!("stream lane full; batch dropped");
                        }
                    }
                }
                if ended && ring.is_empty() {
                    return;
                }
            }
        }
    }
}

/// `journalctl` for one unit (argv from [`journal_args`], following).
pub fn journal_log_stream(ctx: &StreamContext, unit: &UnitRef) -> BoxStream<'static, LogEvent> {
    spawn_log_command(
        ctx.journalctl.clone(),
        journal_args(unit, ctx.agent_uid, true),
        LineParser::Journal,
    )
}

/// How a command's stdout lines become [`LogLine`]s.
#[derive(Debug, Clone, Copy)]
pub enum LineParser {
    Journal,
    Plain,
}

struct Proc {
    child: tokio::process::Child,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    parser: LineParser,
    done: bool,
}

/// Run `program argv` directly (no shell, empty environment except `PATH`,
/// `LANG`) and yield its stdout lines. The child is killed when the stream is
/// dropped. A missing binary or a failing exit becomes one `LogEvent::Error`.
pub fn spawn_log_command(
    program: OsString,
    argv: Vec<String>,
    parser: LineParser,
) -> BoxStream<'static, LogEvent> {
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&argv)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()))
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let name = program.to_string_lossy().into_owned();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return error_stream(&format!("{name} not found on this node"));
        }
        Err(e) => return error_stream(&format!("could not start {name}: {e}")),
    };
    let Some(stdout) = child.stdout.take() else {
        return error_stream(&format!("{name}: no stdout"));
    };
    let state = Proc {
        child,
        lines: BufReader::new(stdout).lines(),
        parser,
        done: false,
    };
    stream::unfold(state, move |mut st| {
        let name = name.clone();
        async move {
            if st.done {
                return None;
            }
            match st.lines.next_line().await {
                Ok(Some(line)) => {
                    let ev = match st.parser {
                        LineParser::Journal => LogEvent::Line(parse_journal_line(&line)),
                        LineParser::Plain => LogEvent::Line(plain_line(&line, LogStream::Stdout, None)),
                    };
                    Some((ev, st))
                }
                Ok(None) | Err(_) => {
                    st.done = true;
                    let status = st.child.wait().await.ok();
                    if status.is_some_and(|s| s.success()) {
                        return None;
                    }
                    let mut err = String::new();
                    if let Some(mut e) = st.child.stderr.take() {
                        let _ = e.read_to_string(&mut err).await;
                    }
                    let msg = if name.ends_with("journalctl") {
                        journal_failure_message(&err)
                    } else {
                        let first = err.lines().next().unwrap_or("exited with an error");
                        format!("{name}: {first}")
                    };
                    Some((LogEvent::Error(msg), st))
                }
            }
        }
    })
    .boxed()
}

fn plain_line(text: &str, stream: LogStream, ts: Option<i64>) -> LogLine {
    let (kept, truncated) = crabeye_proto::truncate_log_text(text);
    LogLine {
        ts_unix_ms: ts,
        stream,
        priority: None,
        text: kept.to_string(),
        truncated,
    }
}

/// Docker `logs?follow&stdout&stderr&timestamps&tail=200`, split into lines.
pub async fn docker_log_stream(docker: &DockerModule, id: &ContainerId) -> BoxStream<'static, LogEvent> {
    let Some(engine) = docker.engine().await else {
        return error_stream("Docker is not available on this node");
    };
    let chunks = engine.logs(id.as_str(), LOG_INITIAL_TAIL_LINES, true);
    let state = (chunks, LineSplitter::default(), LineSplitter::default());
    stream::unfold(state, |(mut chunks, mut out, mut err)| async move {
        match chunks.next().await {
            Some(Ok(chunk)) => {
                let (splitter, stream) = if chunk.stderr {
                    (&mut err, LogStream::Stderr)
                } else {
                    (&mut out, LogStream::Stdout)
                };
                let lines: Vec<LogEvent> = splitter
                    .push(&chunk.bytes)
                    .into_iter()
                    .map(|l| {
                        let (ts, text) = split_timestamp(&l);
                        LogEvent::Line(plain_line(text, stream, ts))
                    })
                    .collect();
                Some((stream::iter(lines), (chunks, out, err)))
            }
            Some(Err(e)) => Some((
                stream::iter(vec![LogEvent::Error(format!("docker logs: {e}"))]),
                (stream::empty().boxed(), out, err),
            )),
            None => None,
        }
    })
    .flatten()
    .boxed()
}

async fn run_stats(ctx: &StreamContext, docker: &DockerModule, id: ContainerId, lanes: Lanes) {
    let topic = StreamTopic::ContainerStats { id: id.clone() };
    let Some(engine) = docker.engine().await else {
        stream_error(&lanes, topic, "Docker is not available on this node");
        return;
    };
    let mut samples = engine.stats(id.as_str());
    let mut last: Option<Instant> = None;
    while let Some(sample) = samples.next().await {
        let s = match sample {
            Ok(s) => s,
            Err(e) => {
                stream_error(&lanes, topic, format!("docker stats: {e}"));
                return;
            }
        };
        if last.is_some_and(|t| t.elapsed() < ctx.stats_every) {
            continue;
        }
        last = Some(Instant::now());
        let frame = AgentMessage::ContainerStats(ContainerStats {
            id: id.clone(),
            ts_unix_ms: now_unix_ms(),
            cpu_pct: cpu_percent(s.total, s.pre_total, s.system, s.pre_system, s.online_cpus),
            mem_used_bytes: s.mem_used,
            mem_limit_bytes: s.mem_limit,
            net_rx_bytes: s.net_rx,
            net_tx_bytes: s.net_tx,
            blk_read_bytes: s.blk_read,
            blk_write_bytes: s.blk_write,
            pids: s.pids,
        });
        if lanes.stream.is_closed() {
            return;
        }
        // A full lane drops this sample; the next one is 2 s away.
        let _ = lanes.stream.try_send(frame);
    }
    stream_error(&lanes, topic, "docker stats stream ended");
}
