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

    pub fn execute(&self, _action_id: &str, _request: &ActionRequest) -> ActionResult {
        let _ = &self.handlers;
        todo!("M3 green: ActionRunner::execute")
    }
}
