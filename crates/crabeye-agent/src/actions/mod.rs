//! Guarded action runner. `ActionHandler` is the seam Phases 2–4 extend
//! (systemd units, Docker containers, Fail2ban) without touching transport code.

pub mod signal;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crabeye_proto::{ActionReport, ActionRequest, ActionResult, ActionStatus};

pub use signal::{NixSignalSender, SignalGuard, SignalSender};

/// Outcome of one handler invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: ActionStatus,
    pub message: String,
    /// Structured detail (stack restarts), sent with the result and audited.
    pub report: Option<ActionReport>,
}

impl Verdict {
    pub fn new(status: ActionStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            report: None,
        }
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(ActionStatus::Denied, message)
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self::new(ActionStatus::Failed, message)
    }

    pub fn succeeded(message: impl Into<String>) -> Self {
        Self::new(ActionStatus::Succeeded, message)
    }

    pub fn with_report(mut self, report: ActionReport) -> Self {
        self.report = Some(report);
        self
    }
}

/// A boxed, sendable future (async handlers are trait objects).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An action family whose work is async (D-Bus, Docker Engine). It runs on the
/// runtime, never inside `spawn_blocking`.
pub trait AsyncActionHandler: Send + Sync {
    /// `None` when the request belongs to another handler; otherwise the future
    /// that runs every guardrail and then the action.
    fn handle<'a>(&'a self, request: &'a ActionRequest) -> Option<BoxFuture<'a, Verdict>>;
}

/// One family of actions.
pub trait ActionHandler: Send + Sync {
    /// Returns `None` when the request belongs to another handler.
    fn handle(&self, request: &ActionRequest) -> Option<Verdict>;
}

/// Dispatches requests to the registered handlers.
pub struct ActionRunner {
    handlers: Vec<Box<dyn ActionHandler>>,
    async_handlers: Vec<Arc<dyn AsyncActionHandler>>,
}

impl ActionRunner {
    pub fn new(handlers: Vec<Box<dyn ActionHandler>>) -> Self {
        Self {
            handlers,
            async_handlers: Vec::new(),
        }
    }

    /// Add an async handler; async handlers are asked before the sync ones.
    pub fn with_async(mut self, handler: Arc<dyn AsyncActionHandler>) -> Self {
        self.async_handlers.push(handler);
        self
    }

    /// Run the first sync handler that claims `request`. No handler -> `Failed`.
    pub fn execute(&self, action_id: &str, request: &ActionRequest) -> ActionResult {
        let verdict = self
            .handlers
            .iter()
            .find_map(|h| h.handle(request))
            .unwrap_or_else(|| Verdict::failed("no handler registered for this action"));
        result(action_id, verdict)
    }

    /// Async handlers first (on the runtime), then the sync ones on
    /// `spawn_blocking` (they read `/proc` and call `kill(2)`).
    pub async fn run(self: Arc<Self>, action_id: String, request: ActionRequest) -> ActionResult {
        for handler in &self.async_handlers {
            if let Some(fut) = handler.handle(&request) {
                let verdict = fut.await;
                return result(&action_id, verdict);
            }
        }
        let runner = self.clone();
        let id = action_id.clone();
        match tokio::task::spawn_blocking(move || runner.execute(&id, &request)).await {
            Ok(r) => r,
            Err(e) => result(&action_id, Verdict::failed(format!("action task failed: {e}"))),
        }
    }
}

fn result(action_id: &str, verdict: Verdict) -> ActionResult {
    ActionResult {
        action_id: action_id.to_string(),
        status: verdict.status,
        message: verdict.message,
        finished_at_ms: now_unix_ms(),
        report: verdict.report,
    }
}

/// Wall clock in Unix milliseconds (0 if the clock is before 1970).
pub fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
