//! Approvals from paired desktops, over iroh: the open requests they show, the devices that may
//! answer, the server they connect to, and the desktop build that it serves them.

mod open_requests;
mod paired;
mod passkeys;
mod server;
pub mod updates;

use std::{path::PathBuf, sync::OnceLock, time::Duration};

use iroh::EndpointId;
use tokio::sync::{oneshot, watch};

use crate::{approvals::Answer, prompt::Shown};

pub use paired::PairedInfo;
pub use server::serve;

pub struct Devices {
    open: open_requests::OpenRequests,
    paired: paired::PairedDevices,
    passkeys: passkeys::Passkeys,
    /// Goes up when the desktop apps must read the list again: a long poll waits on it.
    version: watch::Sender<u64>,
    /// The broker's own iroh key, which each ticket names. Set when the server is bound.
    endpoint: OnceLock<EndpointId>,
}

impl Devices {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        Ok(Devices {
            open: open_requests::OpenRequests::default(),
            paired: paired::PairedDevices::load(data_dir.join("devices.json")),
            passkeys: passkeys::Passkeys::new()?,
            version: watch::Sender::new(1),
            endpoint: OnceLock::new(),
        })
    }

    /// Shows a request on the paired desktops. The receiver gets the first answer.
    pub fn open(&self, id: &str, title: &str, shown: &Shown, expires_in: Duration) -> oneshot::Receiver<Answer> {
        let answer = self.open.insert(id, title, shown, expires_in);
        self.announce();
        answer
    }

    pub fn close(&self, id: &str) {
        if self.open.remove(id) {
            self.announce();
        }
    }

    pub fn paired(&self) -> Vec<PairedInfo> {
        self.paired.info()
    }

    /// A ticket for `agent-vault device add`: `av1.<broker key>.<token>`, for one device and
    /// 10 minutes.
    pub async fn issue_ticket(&self, name: &str) -> Result<String, String> {
        let endpoint = self
            .endpoint
            .get()
            .ok_or("The broker has no device endpoint. Look for 'devices_failed' in the broker's log.")?;
        let token = self.paired.issue_ticket(name).await?;
        Ok(format!("av1.{endpoint}.{token}"))
    }

    /// Removes each device with this name, and ends the long polls, so that a removed device
    /// gets no list. Returns how many it removed.
    pub async fn remove(&self, name: &str) -> Result<usize, String> {
        let removed = self.paired.remove(name).await?;
        if removed > 0 {
            self.announce();
        }
        Ok(removed)
    }

    /// Removes the device with this key, when the device itself asks for it.
    pub async fn unpair(&self, endpoint: EndpointId) -> Result<(), String> {
        self.paired.remove_where(|device| device.endpoint == endpoint).await?;
        self.announce();
        Ok(())
    }

    /// Tells the desktop apps to read the broker's state again: the open requests, the served
    /// build, and the state of the vault.
    pub fn announce(&self) {
        self.version.send_modify(|version| *version += 1);
    }
}
