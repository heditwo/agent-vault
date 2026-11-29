//! The broker's shared state. Each part owns its own locks.

use std::{sync::Arc, time::Duration};

use crate::{
    approvals::Approvals, config::Config, devices::Devices, github::GitHub, history::History, push::Push, vault::Vault,
    writes::Writes,
};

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
    pub writes: Writes,
    pub devices: Devices,
}

impl App {
    pub fn new(config: Config) -> Result<Self, String> {
        let http = http_client();
        let approvals = Arc::new(Approvals::default());
        let revoke = approvals.clone();
        Ok(App {
            // An approval from before a lock must not release a secret after the next unlock.
            vault: Vault::new(config.data_dir.clone(), move || revoke.revoke_all()),
            devices: Devices::new(config.data_dir.clone(), Push::new(http.clone(), config.relay.clone()))?,
            github: GitHub::new(
                http,
                config.github_api.clone(),
                config.github_repo.clone(),
                config.github_token_file.clone(),
            ),
            history: History::new(config.data_dir.join("history.jsonl")),
            approvals,
            writes: Writes::new(config.pending_dir.clone()),
            config,
        })
    }
}
