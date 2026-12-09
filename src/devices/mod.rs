//! Approvals from paired desktops, over iroh: the open requests they show, the devices that may
//! answer, the server they connect to, and the desktop build that it serves them.

mod open_requests;
mod paired;
mod passkeys;
mod server;
pub mod updates;

use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};

use iroh::EndpointId;
use serde_json::json;
use tokio::sync::{oneshot, watch};

use crate::{approvals::Answer, log, prompt::Shown, push::Push};

pub use paired::{PairedDevices, PairedInfo};
pub use server::serve;

pub struct Devices {
    open: open_requests::OpenRequests,
    paired: Arc<PairedDevices>,
    passkeys: passkeys::Passkeys,
    /// Goes up when the desktop apps must read the list again: a long poll waits on it.
    version: watch::Sender<u64>,
    /// The broker's own iroh key, which each ticket names. Set when the server is bound.
    endpoint: OnceLock<EndpointId>,
    push: Push,
}

impl Devices {
    /// `relay` is the push relay for the iPhone app, `None` for no pushes.
    pub fn new(data_dir: PathBuf, http: reqwest::Client, relay: Option<String>) -> Result<Self, String> {
        let paired = Arc::new(PairedDevices::load(data_dir.join("devices.json")));
        Ok(Devices {
            open: open_requests::OpenRequests::default(),
            push: Push::new(http, relay, paired.clone()),
            paired,
            passkeys: passkeys::Passkeys::new()?,
            version: watch::Sender::new(1),
            endpoint: OnceLock::new(),
        })
    }

    /// The broker's fingerprint, as the apps show it before they pair. `None` until the device
    /// server is bound.
    pub fn fingerprint(&self) -> Option<String> {
        self.endpoint.get().map(agent_vault_protocol::fingerprint)
    }

    /// Shows a request on the paired devices, and sends it to the phones that gave a push
    /// address. The receiver gets the first answer.
    pub fn open(&self, id: &str, title: &str, shown: &Shown, expires_in: Duration) -> oneshot::Receiver<Answer> {
        let answer = self.open.insert(id, title, shown, expires_in);
        self.announce();
        self.push.opened(id, title, &shown.parts, expires_in, self.phones());
        answer
    }

    /// Tells the person something on each phone that gave a push address.
    pub fn notify(&self, text: &str) {
        log::event(json!({ "event": "notice", "text": text }));
        self.push.notice(text, self.phones());
    }

    fn phones(&self) -> Vec<agent_vault_protocol::PushRegistration> {
        self.paired.all().into_iter().filter_map(|device| device.push).collect()
    }

    /// Closes a request with its answer, also on the phones' Live Activities.
    pub fn close(&self, id: &str, status: &str, by: &str) {
        if self.open.remove(id) {
            self.announce();
        }
        self.push.closed(id, status, by);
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

    /// Removes each paired device, and ends the long polls, so that no device keeps access.
    /// Returns how many it removed.
    pub async fn remove_all(&self) -> Result<usize, String> {
        let removed = self.paired.remove_all().await?;
        self.announce();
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
