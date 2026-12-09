//! The broker's shared state. Each part owns its own locks.

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    approvals::Approvals, config::Config, devices::Devices, github::GitHub, history::History, reply::Reply,
    vault::Vault, writes::Writes,
};

/// Each check before a prompt and each fill starts a browse process. More than this at the same
/// time uses too much memory, and the person cannot read that many prompts.
const MAX_FILLS: usize = 4;

/// The client for the services that the broker calls: the push relay and GitHub.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("agent-vault/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(300))
        .tcp_keepalive(Duration::from_secs(60))
        .build()
        .expect("HTTP client")
}

pub struct App {
    pub config: Config,
    pub vault: Vault,
    pub github: GitHub,
    pub history: History,
    pub approvals: Arc<Approvals>,
    pub writes: Arc<Writes>,
    pub devices: Devices,
    /// The fills and the checks before a prompt that may run at the same time.
    pub fills: Arc<Semaphore>,
}

/// A place for a check before a prompt. When all places are busy, the caller gets 429 instead of
/// waiting: no approval is wasted, and the limit of open prompts counts sooner.
pub fn fill_place(fills: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, Reply> {
    fills
        .clone()
        .try_acquire_owned()
        .map_err(|_| Reply::error(StatusCode::TOO_MANY_REQUESTS, "Too many fills run now. Call again in a moment."))
}

/// A place for the fill after an approval. The caller waits: a place always comes free, and the
/// approval must not be wasted.
pub async fn wait_fill_place(fills: &Arc<Semaphore>) -> OwnedSemaphorePermit {
    fills.clone().acquire_owned().await.expect("the fills semaphore stays open")
}

impl App {
    pub fn new(config: Config) -> Result<Self, String> {
        let http = http_client();
        let approvals = Arc::new(Approvals::default());
        let writes = Arc::new(Writes::new(config.pending_dir.clone()));
        let revoke = approvals.clone();
        let open_writes = writes.clone();
        Ok(App {
            // An approval or an open write from before a lock must not release a secret after the
            // next unlock.
            vault: Vault::new(config.data_dir.clone(), move || {
                revoke.locked();
                open_writes.locked();
            }),
            devices: Devices::new(config.data_dir.clone(), http.clone(), config.relay.clone())?,
            github: GitHub::new(
                http,
                config.github_api.clone(),
                config.github_repo.clone(),
                config.github_token_file.clone(),
            ),
            history: History::new(config.data_dir.join("history.jsonl")),
            approvals,
            writes,
            fills: Arc::new(Semaphore::new(MAX_FILLS)),
            config,
        })
    }
}
