//! Guarded action runner. `ActionHandler` is the seam Phases 2–4 extend
//! (systemd units, Docker containers, Fail2ban) without touching transport code.

pub mod signal;

use crabeye_proto::{ActionRequest, ActionResult, ActionStatus};

pub use signal::{NixSignalSender, SignalGuard, SignalSender};

/// Outcome of one handler invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: ActionStatus,
    pub message: String,
}

impl Verdict {
    pub fn denied(message: impl Into<String>) -> Self {
        Self {
            status: ActionStatus::Denied,
            message: message.into(),
        }
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            status: ActionStatus::Failed,
            message: message.into(),
        }
    }

    pub fn succeeded(message: impl Into<String>) -> Self {
        Self {
            status: ActionStatus::Succeeded,
            message: message.into(),
        }
    }
}

/// One family of actions.
pub trait ActionHandler: Send + Sync {
    /// Returns `None` when the request belongs to another handler.
    fn handle(&self, request: &ActionRequest) -> Option<Verdict>;
}

/// Dispatches requests to the registered handlers.
pub struct ActionRunner {
    handlers: Vec<Box<dyn ActionHandler>>,
}

impl ActionRunner {
    pub fn new(handlers: Vec<Box<dyn ActionHandler>>) -> Self {
        Self { handlers }
    }

    /// Run the first handler that claims `request`. No handler -> `Failed`.
    pub fn execute(&self, action_id: &str, request: &ActionRequest) -> ActionResult {
        let verdict = self
            .handlers
            .iter()
            .find_map(|h| h.handle(request))
            .unwrap_or_else(|| Verdict::failed("no handler registered for this action"));
        ActionResult {
            action_id: action_id.to_string(),
            status: verdict.status,
            message: verdict.message,
            finished_at_ms: now_unix_ms(),
            report: None,
        }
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
