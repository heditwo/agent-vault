//! The broker's shared state. Each part owns its own locks.

use crate::{
    approvals::Approvals, config::Config, devices::Devices, hark::Hark, history::History, vault::Vault, writes::Writes,
};

pub struct App {
    pub config: Config,
    pub vault: Vault,
    pub hark: Hark,
    pub history: History,
    pub approvals: Approvals,
    pub writes: Writes,
    pub devices: Devices,
}

impl App {
    pub fn new(config: Config, hark_token: String) -> Result<Self, String> {
        Ok(App {
            vault: Vault::new(config.data_dir.clone()),
            hark: Hark::new(config.hark_api.clone(), hark_token),
            history: History::new(config.data_dir.join("history.jsonl")),
            approvals: Approvals::default(),
            writes: Writes::new(config.pending_dir.clone()),
            devices: Devices::new(config.data_dir.clone())?,
            config,
        })
    }
}
