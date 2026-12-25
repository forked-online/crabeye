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
