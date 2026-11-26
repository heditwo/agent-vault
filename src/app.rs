//! The broker's shared state. Each part owns its own locks.

use std::sync::Arc;

use crate::{
    approvals::Approvals, config::Config, devices::Devices, hark::Hark, history::History, vault::Vault, writes::Writes,
};

pub struct App {
    pub config: Config,
    pub vault: Vault,
    pub hark: Hark,
    pub history: History,
    pub approvals: Arc<Approvals>,
    pub writes: Writes,
    pub devices: Devices,
}

impl App {
    /// Without a Hark token in its file, only paired devices can approve.
    pub fn new(config: Config) -> Result<Self, String> {
        let approvals = Arc::new(Approvals::default());
        let revoke = approvals.clone();
        Ok(App {
            // An approval from before a lock must not release a secret after the next unlock.
            vault: Vault::new(config.data_dir.clone(), move || revoke.revoke_all()),
            hark: Hark::new(config.hark_api.clone(), config.hark_token_file.clone()),
            history: History::new(config.data_dir.join("history.jsonl")),
            approvals,
            writes: Writes::new(config.pending_dir.clone()),
            devices: Devices::new(config.data_dir.clone())?,
            config,
        })
    }
}
