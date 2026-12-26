//! M4: broker refcounting, action correlation and live snapshot fan-out.

use crabeye_hub::broker::{Broker, BrokerError};
use crabeye_proto::{
    ActionRequest, ActionResult, ActionStatus, HubMessage, Signal, SocketVisibility,
    UiServerMessage,
};
use tokio::sync::mpsc;

fn drain(rx: &mut mpsc::UnboundedReceiver<HubMessage>) -> Vec<HubMessage> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        out.push(m);
    }
    out
}

fn stream(enabled: bool) -> HubMessage {
    HubMessage::SetProcessStream {
        enabled,
        interval_ms: 2000,
    }
}

#[tokio::test]
async fn process_stream_toggles_only_on_zero_crossings() {
    let b = Broker::new(2000);
    let (tx, mut rx) = mpsc::unbounded_channel();
    b.register_agent("n1", tx);
    assert!(b.is_connected("n1"));
    assert!(
        drain(&mut rx).is_empty(),
        "no stream until someone subscribes"
    );

    b.subscribe("n1");
    b.subscribe("n1");
    assert_eq!(b.subscriber_count("n1"), 2);
    assert_eq!(drain(&mut rx), vec![stream(true)], "0 -> 1 only");

    b.unsubscribe("n1");
    assert!(drain(&mut rx).is_empty(), "2 -> 1 is silent");
    b.unsubscribe("n1");
    assert_eq!(drain(&mut rx), vec![stream(false)], "1 -> 0 disables");
    b.unsubscribe("n1");
    assert_eq!(b.subscriber_count("n1"), 0, "never negative");
    assert!(drain(&mut rx).is_empty());
}

#[tokio::test]
async fn agent_connecting_after_subscribe_gets_enable() {
    let b = Broker::new(2000);
    b.subscribe("n1");
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = b.register_agent("n1", tx);
    assert_eq!(drain(&mut rx), vec![stream(true)]);
    assert!(b.unregister_agent("n1", conn));
    assert!(!b.is_connected("n1"));
    assert!(
        !b.unregister_agent("n1", conn),
        "stale connection id is ignored"
    );
}

#[tokio::test]
async fn reconnect_replaces_old_connection() {
    let b = Broker::new(2000);
    let (tx1, _rx1) = mpsc::unbounded_channel();
    let old = b.register_agent("n1", tx1);
    let (tx2, _rx2) = mpsc::unbounded_channel();
    let new = b.register_agent("n1", tx2);
    assert_ne!(old, new);
    assert!(
        !b.unregister_agent("n1", old),
        "old socket closing must not evict the new one"
    );
    assert!(b.is_connected("n1"));
}

#[tokio::test]
async fn dispatch_correlates_results_by_action_id() {
    let b = Broker::new(2000);
    let req = ActionRequest::SignalProcess {
        pid: 10,
        start_time_ticks: 20,
        signal: Signal::SigTerm,
    };
    assert_eq!(
        b.dispatch("n1", "a1", req.clone()).err(),
        Some(BrokerError::NotConnected("n1".into()))
    );

    let (tx, mut rx) = mpsc::unbounded_channel();
    b.register_agent("n1", tx);
    let waiter = b.dispatch("n1", "a1", req.clone()).expect("dispatch");
    assert_eq!(
        drain(&mut rx),
        vec![HubMessage::ExecuteAction {
            action_id: "a1".into(),
            request: req
        }]
    );
    let result = ActionResult {
        action_id: "a1".into(),
        status: ActionStatus::Succeeded,
        message: "ok".into(),
        finished_at_ms: 1,
        report: None,
    };
    assert!(!b.on_action_result(ActionResult {
        action_id: "unknown".into(),
        ..result.clone()
    }));
    assert!(b.on_action_result(result.clone()));
    assert_eq!(waiter.await.expect("result"), result);
}

#[tokio::test]
async fn snapshots_fan_out_and_are_dropped_when_unwatched() {
    let b = Broker::new(2000);
    let mut events = b.ui_events();
    b.subscribe("n1");
    b.on_snapshot("n1", 5, SocketVisibility::Restricted, vec![]);
    match events.recv().await.expect("event") {
        UiServerMessage::ProcessSnapshot {
            node_id,
            ts_unix_ms,
            socket_visibility,
            ..
        } => {
            assert_eq!(node_id, "n1");
            assert_eq!(ts_unix_ms, 5);
            assert_eq!(socket_visibility, SocketVisibility::Restricted);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(b.latest_snapshot("n1").is_some());
    b.unsubscribe("n1");
    assert!(
        b.latest_snapshot("n1").is_none(),
        "process lists are not kept once nobody watches"
    );
}

// ---- Phase 2 topics (E43, E45, E46, protocol gate) --------------------------

#[tokio::test]
async fn an_agent_going_away_fails_its_pending_actions_at_once() {
    let b = Broker::new(2000);
    let req = ActionRequest::SignalProcess {
        pid: 10,
        start_time_ticks: 20,
        signal: Signal::SigTerm,
    };
    let (tx, _rx) = mpsc::unbounded_channel();
    let conn = b.register_agent("n1", tx);
    let (tx2, _rx2) = mpsc::unbounded_channel();
    b.register_agent("n2", tx2);
    let w1 = b.dispatch("n1", "a1", req.clone()).expect("dispatch");
    let w2 = b.dispatch("n2", "a2", req.clone()).expect("dispatch");
    assert!(b.unregister_agent("n1", conn));
    // The waiter learns now (Err = sender dropped), not after the action timeout.
    let got = tokio::time::timeout(std::time::Duration::from_millis(200), w1).await;
    assert!(matches!(got, Ok(Err(_))), "{got:?}");
    // Another node's pending action is untouched.
    assert!(b.on_action_result(ActionResult {
        action_id: "a2".into(),
        status: ActionStatus::Succeeded,
        message: "ok".into(),
        finished_at_ms: 1,
        report: None,
    }));
    assert_eq!(w2.await.expect("result").status, ActionStatus::Succeeded);
    // A stale connection id going away fails nothing of the live one.
    let (tx3, _rx3) = mpsc::unbounded_channel();
    let old = b.register_agent("n3", tx3);
    let (tx4, _rx4) = mpsc::unbounded_channel();
    b.register_agent("n3", tx4);
    let w3 = b.dispatch("n3", "a3", req).expect("dispatch");
    assert!(!b.unregister_agent("n3", old));
    let still = tokio::time::timeout(std::time::Duration::from_millis(100), w3).await;
    assert!(still.is_err(), "still pending on the live connection");
}

#[tokio::test]
async fn a_lagging_ui_socket_pins_at_most_256_frames() {
    // A slow UI socket keeps at most 256 frames alive (a snapshot can be
    // ~1 MB); past that it lags (and the socket logs it) instead.
    use tokio::sync::broadcast::error::TryRecvError;
    let b = Broker::new(2000);
    let mut slow = b.ui_events();
    for _ in 0..300 {
        b.publish(UiServerMessage::Fleet { nodes: vec![] });
    }
    assert_eq!(slow.try_recv().err(), Some(TryRecvError::Lagged(44)));
    assert_eq!(crabeye_hub::broker::UI_BROADCAST_CAPACITY, 256);
}

mod topics {
    use super::drain;
    use crabeye_hub::broker::Broker;
    use crabeye_proto::{
        HubMessage, LogBatch, LogLine, LogSource, LogStream, ModuleState, StreamTopic,
        SystemdScopeStatus, SystemdUnitsSnapshot, UiServerMessage, UnitName, UnitRef, UnitScope,
    };
    use tokio::sync::mpsc;

    fn set(topic: &StreamTopic, enabled: bool) -> HubMessage {
        HubMessage::SetStream {
            topic: topic.clone(),
            enabled,
        }
    }

    fn logs() -> StreamTopic {
        StreamTopic::Logs {
            source: LogSource::Unit {
                unit: UnitRef {
                    scope: UnitScope::System,
                    name: UnitName::parse("nginx.service").expect("name"),
                },
            },
        }
    }

    fn source() -> LogSource {
        match logs() {
            StreamTopic::Logs { source } => source,
            _ => unreachable!(),
        }
    }

    fn batch(seq: u64, from: usize, n: usize, dropped: u64) -> LogBatch {
        LogBatch {
            source: source(),
            seq,
            lines: (from..from + n)
                .map(|i| LogLine {
                    ts_unix_ms: None,
                    stream: LogStream::Journal,
                    priority: None,
                    text: format!("l{i}"),
                    truncated: false,
                })
                .collect(),
            dropped_lines: dropped,
            epoch: 1,
            replay: false,
            notice: None,
        }
    }

    fn units() -> SystemdUnitsSnapshot {
        SystemdUnitsSnapshot {
            ts_unix_ms: 1,
            scopes: vec![SystemdScopeStatus {
                scope: UnitScope::System,
                state: ModuleState::Unavailable,
                detail: Some("no bus".into()),
            }],
            units: vec![],
            skipped_invalid_names: 0,
            truncated: 0,
        }
    }

    #[tokio::test]
    async fn topic_refcount_sends_set_stream_only_on_zero_crossings() {
        let b = Broker::new(2000);
        let (tx, mut rx) = mpsc::unbounded_channel();
        b.register_agent("n1", tx);
        let t = StreamTopic::SystemdUnits;
        assert!(b.subscribe_topic("n1", &t).is_none());
        assert!(b.subscribe_topic("n1", &t).is_none(), "no cache yet");
        assert_eq!(b.topic_count("n1", &t), 2);
        assert_eq!(drain(&mut rx), vec![set(&t, true)], "0 -> 1 only");
        b.unsubscribe_topic("n1", &t);
        assert!(drain(&mut rx).is_empty(), "2 -> 1 is silent");
        b.unsubscribe_topic("n1", &t);
        assert_eq!(drain(&mut rx), vec![set(&t, false)], "1 -> 0 stops the stream");
        b.unsubscribe_topic("n1", &t);
        assert_eq!(b.topic_count("n1", &t), 0, "never negative");
        assert!(drain(&mut rx).is_empty());
        // Topics are independent of each other and of the process stream.
        b.subscribe_topic("n1", &logs());
        b.subscribe_topic("n1", &StreamTopic::Docker);
        assert_eq!(drain(&mut rx), vec![set(&logs(), true), set(&StreamTopic::Docker, true)]);
        assert_eq!(b.subscriber_count("n1"), 0);
    }

    #[tokio::test]
    async fn a_reconnecting_agent_gets_every_subscribed_topic_again() {
        let b = Broker::new(2000);
        b.subscribe_topic("n1", &StreamTopic::SystemdUnits);
        b.subscribe_topic("n1", &logs());
        let (tx, mut rx) = mpsc::unbounded_channel();
        b.register_agent("n1", tx);
        let mut got = drain(&mut rx);
        got.sort_by_key(|m| format!("{m:?}"));
        let mut want = vec![set(&logs(), true), set(&StreamTopic::SystemdUnits, true)];
        want.sort_by_key(|m| format!("{m:?}"));
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn a_phase1_agent_never_gets_set_stream() {
        let b = Broker::new(2000);
        let (tx, mut rx) = mpsc::unbounded_channel();
        b.register_agent_with_protocol("old", tx, 1);
        assert_eq!(b.agent_protocol("old"), Some(1));
        b.subscribe_topic("old", &StreamTopic::SystemdUnits);
        b.unsubscribe_topic("old", &StreamTopic::SystemdUnits);
        assert!(drain(&mut rx).is_empty(), "a protocol 1 agent cannot decode SetStream");
        b.subscribe_topic("old", &StreamTopic::Docker);
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        b.register_agent_with_protocol("old", tx2, 1);
        assert!(drain(&mut rx2).is_empty());
    }

    #[tokio::test]
    async fn late_joiners_get_the_cached_snapshot_and_a_log_replay() {
        let b = Broker::new(2000);
        let mut ui = b.ui_events();
        // Frames for a topic nobody watches are dropped, not cached.
        b.on_units("n1", units());
        assert!(ui.try_recv().is_err());
        b.subscribe_topic("n1", &StreamTopic::SystemdUnits);
        b.on_units("n1", units());
        assert!(matches!(ui.try_recv(), Ok(UiServerMessage::SystemdUnits { .. })));
        match b.subscribe_topic("n1", &StreamTopic::SystemdUnits) {
            Some(UiServerMessage::SystemdUnits { node_id, snapshot }) => {
                assert_eq!(node_id, "n1");
                assert_eq!(snapshot, units());
            }
            other => panic!("{other:?}"),
        }

        b.subscribe_topic("n1", &logs());
        b.on_log_batch("n1", batch(0, 0, 150, 0));
        b.on_log_batch("n1", batch(1, 150, 150, 7));
        match b.subscribe_topic("n1", &logs()) {
            Some(UiServerMessage::LogBatch { batch, .. }) => {
                assert_eq!(batch.lines.len(), 200, "replay ring holds the last 200 lines");
                assert_eq!(batch.lines[0].text, "l100");
                assert_eq!(batch.lines[199].text, "l299");
                assert_eq!(batch.seq, 1, "latest seq");
                assert_eq!(batch.dropped_lines, 7, "current dropped count");
            }
            other => panic!("{other:?}"),
        }
        // The last UI leaves: caches go, a new first subscriber gets nothing stale.
        b.unsubscribe_topic("n1", &logs());
        b.unsubscribe_topic("n1", &logs());
        assert!(b.subscribe_topic("n1", &logs()).is_none());
        assert!(b.subscribe_topic("n1", &logs()).is_none(), "replay was dropped at 0");
    }

    #[tokio::test]
    async fn stack_restart_members_come_from_the_cached_docker_snapshot() {
        use crabeye_proto::{ComposeProjectName, ComposeStack, DockerSnapshot};
        let b = Broker::new(2000);
        let snap = DockerSnapshot {
            ts_unix_ms: 1,
            state: ModuleState::Available,
            detail: None,
            engine_version: None,
            containers: vec![],
            stacks: vec![ComposeStack {
                project: ComposeProjectName::parse("demo").expect("p"),
                services: vec![],
                container_ids: vec![],
                running: 5,
                total: 5,
                protected_count: 1,
            }],
        };
        assert_eq!(b.stack_restart_members("n1", "demo"), None, "no snapshot");
        b.subscribe_topic("n1", &StreamTopic::Docker);
        b.on_docker("n1", snap);
        assert_eq!(b.stack_restart_members("n1", "demo"), Some(4), "non-protected members");
        assert_eq!(b.stack_restart_members("n1", "other"), None);
        assert_eq!(b.stack_restart_members("n2", "demo"), None);
    }

    #[tokio::test]
    async fn the_replay_is_marked_and_holds_only_the_current_epoch() {
        let b = Broker::new(2000);
        let mut ui = b.ui_events();
        b.subscribe_topic("n1", &logs());
        b.on_log_batch("n1", batch(0, 0, 50, 0));
        b.on_log_batch("n1", batch(1, 50, 10, 0));
        // Live frames pass through unmarked.
        match ui.try_recv() {
            Ok(UiServerMessage::LogBatch { batch, .. }) => assert!(!batch.replay),
            other => panic!("{other:?}"),
        }
        match b.subscribe_topic("n1", &logs()) {
            Some(UiServerMessage::LogBatch { batch, .. }) => {
                assert!(batch.replay, "a replay is marked as one");
                assert_eq!((batch.epoch, batch.seq, batch.lines.len()), (1, 1, 60));
            }
            other => panic!("{other:?}"),
        }
        // The agent restarts the stream (new epoch, seq 0, the tail again):
        // the replay forgets the old epoch's lines instead of doubling them.
        let mut restarted = batch(0, 10, 50, 0);
        restarted.epoch = 2;
        b.on_log_batch("n1", restarted);
        let mut notice = batch(1, 0, 0, 0);
        notice.epoch = 2;
        notice.notice = Some("container stopped; logs resume when it starts".into());
        b.on_log_batch("n1", notice);
        match b.subscribe_topic("n1", &logs()) {
            Some(UiServerMessage::LogBatch { batch, .. }) => {
                assert!(batch.replay);
                assert_eq!((batch.epoch, batch.seq, batch.lines.len()), (2, 1, 50));
                assert_eq!(batch.lines[0].text, "l10");
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_agent_going_away_drops_its_caches_but_keeps_subscriptions() {
        let b = Broker::new(2000);
        let (tx, _rx) = mpsc::unbounded_channel();
        let conn = b.register_agent("n1", tx);
        b.subscribe_topic("n1", &StreamTopic::SystemdUnits);
        b.on_units("n1", units());
        assert!(b.unregister_agent("n1", conn));
        assert_eq!(b.topic_count("n1", &StreamTopic::SystemdUnits), 1);
        assert!(b.subscribe_topic("n1", &StreamTopic::SystemdUnits).is_none(), "no stale snapshot");
    }
}

#[test]
fn a_firewall_countdown_whose_resolution_was_lost_expires() {
    // G2-L3: the cached countdown (hub guard "another change is awaiting
    // confirmation", late UIs) never expired when a resolution was lost.
    // It ends a grace after its own deadline; the agent re-sends it every 5 s.
    let b = Broker::new(2000);
    b.set_firewall_pending_grace(std::time::Duration::from_millis(100));
    let p = crabeye_proto::PendingFirewallChange {
        change_id: crabeye_proto::ChangeId::parse("c-1").expect("id"),
        change: crabeye_proto::FirewallChange::SetDefaultIncoming { policy: crabeye_proto::FirewallPolicy::Deny },
        backend: crabeye_proto::FirewallBackend::Ufw,
        applied_at_unix_ms: 0,
        deadline_unix_ms: 50,
        timeout_ms: 60_000,
        remaining_ms: 50,
    };
    b.on_firewall_pending("n1", p);
    assert!(b.firewall_pending("n1").is_some());
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(b.firewall_pending("n1").is_none(), "expired after deadline + grace");
    assert!(b.firewall_pending_frames().is_empty());
}
