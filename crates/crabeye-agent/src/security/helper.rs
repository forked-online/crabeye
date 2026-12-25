//! P3-M3 red: the helper runner's API, not built yet.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crabeye_proto::sec_helper::{HelperError, HelperOp, HelperResult};

use crate::actions::BoxFuture;
use crate::config::SecHelperConfig;

pub const NOT_INSTALLED: &str = "crabeye-sec-helper is not installed";
pub const NO_SUDO_RIGHTS: &str = "no sudo rights for crabeye-sec-helper (install deploy/sudoers/crabeye-sec)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    Unavailable(String),
    Restricted(String),
    Helper(HelperError),
}

impl CallError {
    pub fn message(&self) -> String {
        String::new()
    }
}

pub trait SecHelper: Send + Sync {
    fn call<'a>(&'a self, op: HelperOp) -> BoxFuture<'a, Result<HelperResult, CallError>>;
}

#[derive(Debug, Clone)]
pub struct HelperRunner {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub timeout: Duration,
    pub requires: Option<PathBuf>,
    pub sudo: bool,
}

impl HelperRunner {
    pub fn sudo(helper: PathBuf) -> Self {
        Self { program: helper, args: vec![], env: vec![], timeout: Duration::from_secs(20), requires: None, sudo: true }
    }

    pub fn direct(helper: PathBuf, _test_config: Option<PathBuf>) -> Self {
        Self::sudo(helper)
    }

    pub fn from_config(cfg: &SecHelperConfig) -> Self {
        Self::sudo(cfg.path.clone())
    }

    pub async fn run(&self, _op: HelperOp) -> Result<HelperResult, CallError> {
        Err(CallError::Restricted("not implemented".into()))
    }
}

impl SecHelper for HelperRunner {
    fn call<'a>(&'a self, op: HelperOp) -> BoxFuture<'a, Result<HelperResult, CallError>> {
        Box::pin(self.run(op))
    }
}
