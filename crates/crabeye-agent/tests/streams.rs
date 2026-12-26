//! P2-M4: backpressure (ring, batcher, pump), log producers (journalctl argv
//! runner, Docker logs), stats rate, and the SetStream topic manager.

mod support;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crabeye_agent::docker::{DockerModule, DockerSettings};
use crabeye_agent::streams::batcher::Batcher;
use crabeye_agent::streams::ring::LogRing;
use crabeye_agent::streams::{
    journal_log_stream, pump_logs, spawn_log_command, Lanes, LatestLane, LineParser, LogEvent,
    PumpEnd, StreamContext, TopicManager, MAX_LOG_TOPICS, MAX_STATS_TOPICS,
};
use crabeye_agent::systemd::{SystemdModule, SystemdSettings};
use crabeye_proto::{
    encode, AgentMessage, ContainerId, LogLine, LogSource, LogStream, ModuleState, StreamTopic,
    UnitName, UnitRef, UnitScope, CONTAINER_STOPPED_NOTICE, LOG_BATCH_MAX_BYTES,
    LOG_LINE_MAX_BYTES, LOG_RING_MAX_BYTES, LOG_RING_MAX_LINES,
};
use futures_util::stream::{self, BoxStream, StreamExt};
use support::fake_docker::{container, hex_id, FakeDocker};
use tokio::sync::mpsc;

fn line(i: usize) -> LogLine {
    LogLine {
        ts_unix_ms: Some(i as i64),
        stream: LogStream::Stdout,
        priority: None,
        text: format!("line {i}"),
        truncated: false,
    }
}

fn source() -> LogSource {
    LogSource::Unit {
        unit: UnitRef {
            scope: UnitScope::System,
            name: UnitName::parse("nginx.service").expect("name"),
        },
    }
}

fn lanes(capacity: usize) -> (Lanes, mpsc::UnboundedReceiver<AgentMessage>, mpsc::Receiver<AgentMessage>) {
    let (out, out_rx) = mpsc::unbounded_channel();
    let (stream, stream_rx) = mpsc::channel(capacity);
    (Lanes { out, stream }, out_rx, stream_rx)
}

fn ctx() -> StreamContext {
    StreamContext::new(None, None)
}

fn batch(msg: &AgentMessage) -> &crabeye_proto::LogBatch {
    match msg {
        AgentMessage::LogBatch(b) => b,
        other => panic!("expected LogBatch, got {other:?}"),
    }
}

// ---- ring (E36, E37) ---------------------------------------------------------------

#[test]
fn ring_drops_oldest_past_the_line_cap_and_counts_exactly() {
    let mut r = LogRing::new(LOG_RING_MAX_LINES, LOG_RING_MAX_BYTES);
    for i in 0..2500 {
        r.push(line(i));
    }
    assert_eq!(r.len(), 2000);
    assert_eq!(r.dropped(), 500);
    assert_eq!(r.front().map(|l| l.text.as_str()), Some("line 500"), "newest 2000 kept");
}

#[test]
fn ring_drops_by_bytes_too() {
    let mut r = LogRing::new(LOG_RING_MAX_LINES, LOG_RING_MAX_BYTES);
    let long = "x".repeat(LOG_LINE_MAX_BYTES);
    for _ in 0..200 {
        r.push(LogLine {
            text: long.clone(),
            ..line(0)
        });
    }
    assert!(r.bytes() <= LOG_RING_MAX_BYTES, "{}", r.bytes());
    assert_eq!(r.len(), LOG_RING_MAX_BYTES / LOG_LINE_MAX_BYTES);
    assert_eq!(r.dropped(), 200 - (LOG_RING_MAX_BYTES / LOG_LINE_MAX_BYTES) as u64);
}

// ---- batcher (E39) --------------------------------------------------------------

#[test]
fn batches_never_exceed_64_kib_even_with_worst_case_escaping() {
    let mut r = LogRing::new(LOG_RING_MAX_LINES, LOG_RING_MAX_BYTES * 8);
    // \u0001 escapes to 6 bytes each: an 8 KiB line becomes ~48 KiB of JSON.
    let nasty = "\u{1}".repeat(LOG_LINE_MAX_BYTES);
    for i in 0..20 {
        r.push(LogLine {
            text: if i % 2 == 0 { nasty.clone() } else { format!("short {i}") },
            ..line(i)
        });
    }
    let mut b = Batcher::new(source(), LOG_BATCH_MAX_BYTES);
    let mut seqs = Vec::new();
    let mut total = 0;
    while let Some(frame) = b.next_frame(&mut r) {
        let len = encode(&frame).expect("encode").len();
        assert!(len <= LOG_BATCH_MAX_BYTES, "frame of {len} bytes");
        let bt = batch(&frame);
        assert!(!bt.lines.is_empty());
        total += bt.lines.len();
        seqs.push(bt.seq);
    }
    assert_eq!(total, 20, "every line leaves, in order");
    assert_eq!(seqs, (0..seqs.len() as u64).collect::<Vec<_>>(), "seq +1 per batch");
    assert!(b.next_frame(&mut r).is_none(), "nothing new: no frame");
}

#[test]
fn dropped_lines_are_cumulative_and_reported_even_without_new_lines() {
    let mut r = LogRing::new(10, LOG_RING_MAX_BYTES);
    let mut b = Batcher::new(source(), LOG_BATCH_MAX_BYTES);
    for i in 0..25 {
        r.push(line(i));
    }
    let f = b.next_frame(&mut r).expect("frame");
    assert_eq!(batch(&f).dropped_lines, 15);
    assert_eq!(batch(&f).lines.len(), 10);
    for i in 25..40 {
        r.push(line(i));
    }
    let f = b.next_frame(&mut r).expect("frame");
    assert_eq!(batch(&f).dropped_lines, 20, "cumulative since the stream started");
}

// ---- pump: cadence, initial tail, slow consumer (E40, E41, E42) ------------------

#[tokio::test(start_paused = true)]
async fn batches_leave_at_most_every_100ms() {
    let (l, _out, mut rx) = lanes(64);
    let producer: BoxStream<'static, LogEvent> = stream::unfold(0usize, |i| async move {
        if i >= 300 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
        Some((LogEvent::Line(line(i)), i + 1))
    })
    .boxed();
    let c = ctx();
    let task = tokio::spawn(async move { pump_logs(&c, source(), producer, l).await });
    let mut stamps = Vec::new();
    let mut lines = 0;
    while let Some(m) = rx.recv().await {
        stamps.push(tokio::time::Instant::now());
        lines += batch(&m).lines.len();
    }
    task.await.expect("pump");
    assert_eq!(lines, 300);
    for w in stamps.windows(2) {
        assert!(w[1] - w[0] >= Duration::from_millis(100), "{:?}", w[1] - w[0]);
    }
}

#[tokio::test(start_paused = true)]
async fn the_initial_tail_of_200_lines_arrives_in_the_first_batches_in_order() {
    let (l, _out, mut rx) = lanes(64);
    let producer = stream::iter((0..200).map(|i| LogEvent::Line(line(i))))
        .chain(stream::pending())
        .boxed();
    let c = ctx();
    let task = tokio::spawn(async move { pump_logs(&c, source(), producer, l).await });
    let first = rx.recv().await.expect("first batch");
    let b = batch(&first);
    assert_eq!(b.seq, 0);
    assert_eq!(b.dropped_lines, 0);
    assert_eq!(b.lines.len(), 200, "200 short lines fit one 64 KiB batch");
    assert_eq!(b.lines[0].text, "line 0");
    assert_eq!(b.lines[199].text, "line 199");
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_slow_consumer_bounds_memory_and_counts_drops() {
    // Lane of 1, never read until the end: the ring holds 2000 lines at most.
    let (l, _out, mut rx) = lanes(1);
    let producer = stream::iter((0..10_000).map(|i| LogEvent::Line(line(i))))
        .chain(stream::pending())
        .boxed();
    let c = ctx();
    let task = tokio::spawn(async move { pump_logs(&c, source(), producer, l).await });
    tokio::time::sleep(Duration::from_secs(2)).await;
    // One frame sits in the lane; the rest waited in the ring and aged out.
    let mut frames = Vec::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        while let Ok(m) = rx.try_recv() {
            frames.push(m);
        }
    }
    task.abort();
    let first = batch(&frames[0]);
    assert_eq!(
        first.lines[0].text,
        format!("line {}", first.dropped_lines),
        "the oldest lines were dropped, the rest kept in order"
    );
    assert!(first.dropped_lines >= 10_000 - 2000, "the ring held at most 2000 lines");
    let last = batch(frames.last().expect("frames"));
    let received: usize = frames.iter().map(|f| batch(f).lines.len()).sum();
    assert_eq!(
        received as u64 + last.dropped_lines,
        10_000,
        "every line is either delivered or counted as dropped"
    );
    assert!(last.dropped_lines >= 10_000 - 2000 - first.lines.len() as u64, "{}", last.dropped_lines);
    let seqs: Vec<u64> = frames.iter().map(|f| batch(f).seq).collect();
    assert_eq!(seqs, (0..seqs.len() as u64).collect::<Vec<_>>(), "no seq gap from the agent");
}

#[tokio::test(start_paused = true)]
async fn a_producer_error_becomes_a_stream_error_after_the_lines() {
    let (l, mut out, mut rx) = lanes(8);
    let producer = stream::iter(vec![LogEvent::Line(line(1)), LogEvent::Error("boom".into())]).boxed();
    let c = ctx();
    pump_logs(&c, source(), producer, l).await;
    let m = rx.recv().await.expect("batch");
    assert_eq!(batch(&m).lines.len(), 1);
    match out.recv().await.expect("error") {
        AgentMessage::StreamError { topic, message } => {
            assert_eq!(topic, StreamTopic::Logs { source: source() });
            assert_eq!(message, "boom");
        }
        other => panic!("{other:?}"),
    }
}

// ---- command producers (E13, E43 child kill) ------------------------------------------

#[tokio::test]
async fn a_command_producer_parses_journal_json_lines() {
    let dir = tempfile::tempdir().expect("tmp");
    let file = dir.path().join("journal.json");
    std::fs::write(
        &file,
        "{\"MESSAGE\":\"one\",\"PRIORITY\":\"3\"}\n{\"MESSAGE\":\"two\"}\nnot json\n",
    )
    .expect("write");
    let s = spawn_log_command(
        OsString::from("cat"),
        vec![file.display().to_string()],
        LineParser::Journal,
    );
    let got: Vec<LogEvent> = s.collect().await;
    let texts: Vec<String> = got
        .iter()
        .map(|e| match e {
            LogEvent::Line(l) => l.text.clone(),
            LogEvent::Error(m) => format!("ERR {m}"),
        })
        .collect();
    assert_eq!(texts, vec!["one", "two", "not json"]);
    assert!(matches!(&got[0], LogEvent::Line(l) if l.priority == Some(3) && l.stream == LogStream::Journal));
}

#[tokio::test]
async fn a_missing_journalctl_becomes_one_error() {
    let mut c = ctx();
    c.journalctl = OsString::from("/nonexistent/crabeye-test/journalctl");
    let unit = UnitRef {
        scope: UnitScope::System,
        name: UnitName::parse("nginx.service").expect("name"),
    };
    let got: Vec<LogEvent> = journal_log_stream(&c, &unit).collect().await;
    assert_eq!(got.len(), 1);
    assert!(matches!(&got[0], LogEvent::Error(m) if m.contains("not found")), "{got:?}");
}

#[tokio::test]
async fn a_failing_command_reports_its_stderr() {
    let s = spawn_log_command(
        OsString::from("ls"),
        vec!["/nonexistent/crabeye-test-dir".into()],
        LineParser::Plain,
    );
    let got: Vec<LogEvent> = s.collect().await;
    assert!(
        matches!(got.last(), Some(LogEvent::Error(m)) if m.starts_with("ls: ") && m.contains("nonexistent")),
        "{got:?}"
    );
}

fn processes_with_arg(needle: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    for e in std::fs::read_dir("/proc").expect("proc").flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
        if let Ok(cmd) = std::fs::read(e.path().join("cmdline")) {
            if String::from_utf8_lossy(&cmd).contains(needle) {
                pids.push(pid);
            }
        }
    }
    pids
}

#[tokio::test]
async fn dropping_a_log_stream_kills_its_child() {
    let dir = tempfile::tempdir().expect("tmp");
    let file = dir.path().join("follow-me.log");
    std::fs::write(&file, "first\n").expect("write");
    let needle = file.display().to_string();
    let mut s = spawn_log_command(OsString::from("tail"), vec!["-f".into(), needle.clone()], LineParser::Plain);
    let first = tokio::time::timeout(Duration::from_secs(5), s.next()).await.expect("line");
    assert!(matches!(first, Some(LogEvent::Line(ref l)) if l.text == "first"), "{first:?}");
    assert_eq!(processes_with_arg(&needle).len(), 1, "tail -f is running");
    drop(s);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !processes_with_arg(&needle).is_empty() {
        assert!(std::time::Instant::now() < deadline, "child still alive after the stream was dropped");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---- topic manager (SetStream) ----------------------------------------------------------

fn missing_systemd(dir: &std::path::Path) -> Arc<SystemdModule> {
    Arc::new(SystemdModule::new(SystemdSettings {
        system_bus_path: dir.join("no-bus"),
        user_bus_paths: vec![],
        extra_protected_units: vec![],
        agent_uid: nix::unistd::geteuid().as_raw(),
        job_timeout: Duration::from_secs(1),
        connect_timeout: Duration::from_secs(1),
        call_timeout: Duration::from_secs(1),
        action_deadline: Duration::from_secs(9),
    }))
}

fn docker_at(socket: PathBuf) -> Arc<DockerModule> {
    Arc::new(DockerModule::new(DockerSettings {
        socket,
        extra_protected_containers: vec![],
        connect_timeout: Duration::from_secs(2),
    }))
}

async fn next_out(rx: &mut mpsc::UnboundedReceiver<AgentMessage>) -> AgentMessage {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("frame in time")
        .expect("lane open")
}

#[tokio::test]
async fn set_stream_starts_and_stops_topics() {
    let dir = tempfile::tempdir().expect("tmp");
    let c = Arc::new(StreamContext::new(
        Some(missing_systemd(dir.path())),
        Some(docker_at(dir.path().join("no-docker.sock"))),
    ));
    let (l, mut out, _rx) = lanes(8);
    let mut tm = TopicManager::new(c, l);
    tm.set(StreamTopic::SystemdUnits, true);
    tm.set(StreamTopic::SystemdUnits, true);
    match next_out(&mut out).await {
        AgentMessage::SystemdUnits(s) => {
            assert_eq!(s.scopes.len(), 1);
            assert_eq!(s.scopes[0].state, ModuleState::Unavailable, "graceful state, no error");
        }
        other => panic!("{other:?}"),
    }
    tm.set(StreamTopic::Docker, true);
    match next_out(&mut out).await {
        AgentMessage::DockerSnapshot(s) => assert_eq!(s.state, ModuleState::Unavailable),
        other => panic!("{other:?}"),
    }
    assert_eq!(tm.active().len(), 2, "enabling twice runs one task");
    tm.set(StreamTopic::SystemdUnits, false);
    tm.set(StreamTopic::Docker, false);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(tm.active().is_empty());
    // A unit log topic with journalctl absent ends with a StreamError.
    let mut c2 = StreamContext::new(None, None);
    c2.journalctl = OsString::from("/nonexistent/crabeye-test/journalctl");
    let (l2, mut out2, _rx2) = lanes(8);
    let mut tm2 = TopicManager::new(Arc::new(c2), l2);
    tm2.set(StreamTopic::Logs { source: source() }, true);
    match next_out(&mut out2).await {
        AgentMessage::StreamError { message, .. } => assert!(message.contains("not found"), "{message}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn docker_topics_stream_snapshots_logs_and_rate_limited_stats() {
    let mut web = container(1, "web", "running");
    web.logs = (0..250).map(|i| (i % 5 == 0, format!("msg {i}"))).collect();
    let fake = FakeDocker::start(vec![web]).await;
    let mut c = StreamContext::new(None, Some(docker_at(fake.socket.clone())));
    c.stats_every = Duration::from_millis(350);
    let (l, mut out, mut rx) = lanes(8);
    let mut tm = TopicManager::new(Arc::new(c), l);
    let id = ContainerId::parse(&hex_id(1)).expect("id");

    tm.set(StreamTopic::Docker, true);
    match next_out(&mut out).await {
        AgentMessage::DockerSnapshot(s) => {
            assert_eq!(s.state, ModuleState::Available);
            assert_eq!(s.containers.len(), 1);
        }
        other => panic!("{other:?}"),
    }
    // A container event triggers a fresh (debounced) snapshot.
    let pump_fake = fake.clone();
    let pump = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            pump_fake.emit_event("start", &hex_id(1));
        }
    });
    assert!(matches!(next_out(&mut out).await, AgentMessage::DockerSnapshot(_)));
    pump.abort();
    tm.set(StreamTopic::Docker, false);

    tm.set(StreamTopic::Logs { source: LogSource::Container { id: id.clone() } }, true);
    let mut lines = Vec::new();
    while lines.len() < 250 {
        let m = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("batch").expect("open");
        lines.extend(batch(&m).lines.clone());
    }
    assert_eq!(lines[0].text, "msg 0");
    assert_eq!(lines[0].stream, LogStream::Stderr);
    assert_eq!(lines[1].stream, LogStream::Stdout);
    assert!(lines[0].ts_unix_ms.is_some(), "timestamps parsed");
    assert!(fake.seen().iter().any(|s| s.contains("/logs?") && s.contains("follow=true") && s.contains("tail=200")));
    tm.set(StreamTopic::Logs { source: LogSource::Container { id: id.clone() } }, false);

    tm.set(StreamTopic::ContainerStats { id: id.clone() }, true);
    let start = tokio::time::Instant::now();
    let mut samples = 0;
    while start.elapsed() < Duration::from_millis(1200) {
        if let Ok(Some(AgentMessage::ContainerStats(s))) =
            tokio::time::timeout(Duration::from_millis(100), rx.recv()).await
        {
            assert_eq!(s.id, id);
            assert_eq!(s.pids, 3);
            assert!(s.cpu_pct > 0.0);
            samples += 1;
        }
    }
    // The fake sends 10/s; one per 350 ms leaves.
    assert!((2..=5).contains(&samples), "{samples} samples in 1.2 s");
    assert!(fake.unexpected().is_empty());
}

// ---- round 1: epochs, container log re-attach, lanes, topic cap (G2-M1, M2, L1, L2, L10) ----

#[test]
fn every_stream_start_has_a_new_increasing_epoch_on_every_frame() {
    let mut a = Batcher::new(source(), LOG_BATCH_MAX_BYTES);
    let mut b = Batcher::new(source(), LOG_BATCH_MAX_BYTES);
    assert!(a.epoch() > 0, "epochs start from the agent's clock");
    assert!(b.epoch() > a.epoch(), "a later stream start has a larger epoch");
    assert!(b.epoch() < (1u64 << 53), "exact as a JS number");
    let mut ring = LogRing::new(10, 1 << 20);
    ring.push(line(1));
    let f = a.next_frame(&mut ring).expect("frame");
    assert_eq!((batch(&f).epoch, batch(&f).seq, batch(&f).replay), (a.epoch(), 0, false));
    // A notice continues the epoch's seq and carries no lines.
    let n = a.notice_frame(CONTAINER_STOPPED_NOTICE);
    let nb = batch(&n);
    assert_eq!((nb.epoch, nb.seq, nb.lines.len()), (a.epoch(), 1, 0));
    assert_eq!(nb.notice.as_deref(), Some(CONTAINER_STOPPED_NOTICE));
    ring.push(line(2));
    let g = b.next_frame(&mut ring).expect("frame");
    assert_eq!((batch(&g).epoch, batch(&g).seq), (b.epoch(), 0));
}

#[tokio::test(start_paused = true)]
async fn pump_logs_says_how_it_ended() {
    let c = ctx();
    let (l, _out, mut rx) = lanes(8);
    let producer = stream::iter(vec![LogEvent::Line(line(1))]).boxed();
    match pump_logs(&c, source(), producer, l).await {
        PumpEnd::Ended(b) => assert_eq!(batch(&rx.recv().await.expect("batch")).epoch, b.epoch()),
        other => panic!("{other:?}"),
    }
    let (l, _out, _rx) = lanes(8);
    let producer = stream::iter(vec![LogEvent::Error("boom".into())]).boxed();
    assert!(matches!(pump_logs(&c, source(), producer, l).await, PumpEnd::Failed));
    let (l, _out, rx) = lanes(8);
    drop(rx);
    let producer = stream::iter(vec![LogEvent::Line(line(1))]).chain(stream::pending()).boxed();
    assert!(matches!(pump_logs(&c, source(), producer, l).await, PumpEnd::Closed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lines_are_delivered_or_counted_while_other_senders_compete_for_the_lane() {
    // Two pumps and a stats-like sender share a lane of 1 (G2-L1): a line that
    // left a ring is never lost uncounted.
    let (l, _out, mut rx) = lanes(1);
    let c = Arc::new(ctx());
    let mk = |tag: &'static str| {
        stream::iter((0..3000).map(move |i| {
            LogEvent::Line(LogLine {
                text: format!("{tag} {i}"),
                ..line(i)
            })
        }))
        .chain(stream::pending())
        .boxed()
    };
    let src_b = LogSource::Container {
        id: ContainerId::parse(&hex_id(9)).expect("id"),
    };
    let (c1, l1) = (c.clone(), l.clone());
    let p1 = tokio::spawn(async move { pump_logs(&c1, source(), mk("a"), l1).await });
    let (c2, l2, sb) = (c.clone(), l.clone(), src_b.clone());
    let p2 = tokio::spawn(async move { pump_logs(&c2, sb, mk("b"), l2).await });
    let l3 = l.clone();
    let noise = tokio::spawn(async move {
        loop {
            let _ = l3.stream.try_send(AgentMessage::Heartbeat { ts_unix_ms: 0 });
            tokio::task::yield_now().await;
        }
    });
    let mut got: std::collections::HashMap<bool, (usize, u64)> = Default::default();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(AgentMessage::LogBatch(b))) =
            tokio::time::timeout(Duration::from_millis(50), rx.recv()).await
        {
            let e = got.entry(b.source == source()).or_default();
            e.0 += b.lines.len();
            e.1 = e.1.max(b.dropped_lines);
        }
        if got.values().map(|(n, d)| *n as u64 + d).sum::<u64>() == 6000 {
            break;
        }
    }
    p1.abort();
    p2.abort();
    noise.abort();
    for (is_a, (n, dropped)) in got {
        assert_eq!(n as u64 + dropped, 3000, "source a={is_a}: delivered {n} + dropped {dropped}");
    }
}

fn container_logs(id: &ContainerId) -> StreamTopic {
    StreamTopic::Logs {
        source: LogSource::Container { id: id.clone() },
    }
}

#[tokio::test]
async fn a_container_log_stream_survives_a_stop_and_a_start() {
    let mut web = container(1, "web", "running");
    web.logs = (0..5).map(|i| (false, format!("before {i}"))).collect();
    let fake = FakeDocker::start(vec![web]).await;
    let mut c = StreamContext::new(None, Some(docker_at(fake.socket.clone())));
    c.reattach_poll = Duration::from_millis(50);
    let (l, mut out, mut rx) = lanes(8);
    let mut tm = TopicManager::new(Arc::new(c), l);
    let id = ContainerId::parse(&hex_id(1)).expect("id");
    tm.set(container_logs(&id), true);
    let first = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("batch").expect("open");
    let first = batch(&first).clone();
    assert_eq!((first.seq, first.lines.len()), (0, 5));

    // Docker ends the follow when the container stops: a notice, not silence.
    fake.set_state(&hex_id(1), "exited");
    let notice = match next_out(&mut out).await {
        AgentMessage::LogBatch(b) if b.notice.is_some() => b,
        other => panic!("expected the stopped notice, got {other:?}"),
    };
    assert_eq!(notice.notice.as_deref(), Some(CONTAINER_STOPPED_NOTICE));
    assert_eq!((notice.epoch, notice.seq), (first.epoch, 1));
    assert_eq!(tm.active(), vec![container_logs(&id)], "the topic keeps waiting");

    // It runs again: the agent re-attaches with a new epoch (seq 0, the tail).
    fake.push_log(&hex_id(1), true, "after restart");
    fake.set_state(&hex_id(1), "running");
    let again = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("re-attached").expect("open");
    let again = batch(&again);
    assert!(again.epoch > first.epoch, "{} > {}", again.epoch, first.epoch);
    assert_eq!(again.seq, 0);
    assert_eq!(again.lines.last().map(|l| l.text.as_str()), Some("after restart"));
    assert_eq!(again.lines.len(), 6, "the tail repeats; the UI de-duplicates it");

    // Removed: a StreamError, and the topic ends.
    fake.set_state(&hex_id(1), "exited");
    let _ = next_out(&mut out).await; // the stopped notice
    fake.remove(&hex_id(1));
    match next_out(&mut out).await {
        AgentMessage::StreamError { message, .. } => assert!(message.contains("removed"), "{message}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_journalctl_that_exits_cleanly_is_reported() {
    let mut c = StreamContext::new(None, None);
    c.journalctl = OsString::from("true");
    let (l, mut out, _rx) = lanes(8);
    let mut tm = TopicManager::new(Arc::new(c), l);
    tm.set(StreamTopic::Logs { source: source() }, true);
    match next_out(&mut out).await {
        AgentMessage::StreamError { message, .. } => {
            assert!(message.contains("journalctl exited"), "{message}")
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn log_topics_are_capped_per_agent() {
    let n = u8::try_from(MAX_LOG_TOPICS + 1).expect("small");
    let containers = (1..=n).map(|i| container(i, &format!("c{i}"), "running")).collect();
    let fake = FakeDocker::start(containers).await;
    let c = StreamContext::new(None, Some(docker_at(fake.socket.clone())));
    let (l, mut out, _rx) = lanes(8);
    let mut tm = TopicManager::new(Arc::new(c), l);
    for i in 1..=n {
        tm.set(container_logs(&ContainerId::parse(&hex_id(i)).expect("id")), true);
    }
    assert_eq!(tm.active().len(), MAX_LOG_TOPICS);
    match next_out(&mut out).await {
        AgentMessage::StreamError { topic, message } => {
            assert_eq!(topic, container_logs(&ContainerId::parse(&hex_id(n)).expect("id")));
            assert!(message.contains("32"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    // Stopping one frees a slot.
    tm.set(container_logs(&ContainerId::parse(&hex_id(1)).expect("id")), false);
    tm.set(container_logs(&ContainerId::parse(&hex_id(n)).expect("id")), true);
    assert_eq!(tm.active().len(), MAX_LOG_TOPICS);
    // Other topics are not capped by the log limit.
    tm.set(StreamTopic::Docker, true);
    assert_eq!(tm.active().len(), MAX_LOG_TOPICS + 1);
}

#[tokio::test]
async fn stats_topics_are_capped_per_agent() {
    // G2A-L4 (round 3): like log topics, each stats topic is a Docker stream.
    let n = u8::try_from(MAX_STATS_TOPICS + 1).expect("small");
    let containers = (1..=n).map(|i| container(i, &format!("c{i}"), "running")).collect();
    let fake = FakeDocker::start(containers).await;
    let c = StreamContext::new(None, Some(docker_at(fake.socket.clone())));
    let (l, mut out, _rx) = lanes(8);
    let mut tm = TopicManager::new(Arc::new(c), l);
    let stats = |i: u8| StreamTopic::ContainerStats { id: ContainerId::parse(&hex_id(i)).expect("id") };
    for i in 1..=n {
        tm.set(stats(i), true);
    }
    assert_eq!(tm.active().len(), MAX_STATS_TOPICS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, next_out(&mut out)).await.expect("a StreamError for the extra topic") {
            AgentMessage::StreamError { topic, message } => {
                assert_eq!(topic, stats(n));
                assert!(message.contains(&MAX_STATS_TOPICS.to_string()), "{message}");
                break;
            }
            _ => continue,
        }
    }
    // Stopping one frees a slot; log topics are counted apart.
    tm.set(stats(1), false);
    tm.set(stats(n), true);
    assert_eq!(tm.active().len(), MAX_STATS_TOPICS);
    tm.set(container_logs(&ContainerId::parse(&hex_id(1)).expect("id")), true);
    assert_eq!(tm.active().len(), MAX_STATS_TOPICS + 1);
}

#[tokio::test]
async fn snapshots_wait_in_a_latest_only_lane() {
    let lane = LatestLane::new();
    let snap = |n: usize| crabeye_proto::SystemdUnitsSnapshot {
        ts_unix_ms: n as i64,
        scopes: vec![],
        units: vec![],
        skipped_invalid_names: 0,
        truncated: 0,
    };
    for i in 0..5 {
        lane.put(AgentMessage::SystemdUnits(snap(i))).expect("snapshot");
    }
    assert!(lane.put(AgentMessage::Heartbeat { ts_unix_ms: 1 }).is_err(), "only snapshots");
    tokio::time::timeout(Duration::from_secs(1), lane.ready()).await.expect("ready");
    let got = lane.take();
    assert_eq!(got.len(), 1, "one snapshot of a kind waits at most");
    assert!(matches!(&got[0], AgentMessage::SystemdUnits(s) if s.ts_unix_ms == 4), "the newest");
    assert_eq!(lane.replaced(), 4);
    assert!(lane.take().is_empty());

    // In a session the topic manager puts snapshots there, not on `out`.
    let dir = tempfile::tempdir().expect("tmp");
    let c = Arc::new(StreamContext::new(
        Some(missing_systemd(dir.path())),
        Some(docker_at(dir.path().join("no-docker.sock"))),
    ));
    let (l, mut out, _rx) = lanes(8);
    let lane = LatestLane::new();
    let mut tm = TopicManager::with_latest(c, l, lane.clone());
    tm.set(StreamTopic::SystemdUnits, true);
    tm.set(StreamTopic::Docker, true);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut kinds = Vec::new();
    while kinds.len() < 2 && tokio::time::Instant::now() < deadline {
        let _ = tokio::time::timeout(Duration::from_millis(200), lane.ready()).await;
        for m in lane.take() {
            kinds.push(matches!(m, AgentMessage::SystemdUnits(_)));
        }
    }
    kinds.sort();
    assert_eq!(kinds, vec![false, true], "a Docker and a unit snapshot");
    assert!(out.try_recv().is_err(), "nothing went to the unbounded lane");
}
