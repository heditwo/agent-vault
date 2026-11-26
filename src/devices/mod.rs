//! Approvals from paired desktops, over iroh: the open requests they show, the devices that may
//! answer, and the server they connect to.

mod open_requests;
mod paired;
mod passkeys;
mod server;
mod updates;

use std::{path::PathBuf, time::Duration};

use tokio::sync::{oneshot, watch};

use crate::approvals::Answer;

pub use server::serve;

pub struct Devices {
    open: open_requests::OpenRequests,
    paired: paired::PairedDevices,
    passkeys: passkeys::Passkeys,
    /// Goes up when the desktop apps must read the list again: a long poll waits on it.
    version: watch::Sender<u64>,
}

impl Devices {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        Ok(Devices {
            open: open_requests::OpenRequests::default(),
            paired: paired::PairedDevices::load(data_dir.join("devices.json")),
            passkeys: passkeys::Passkeys::new()?,
            version: watch::Sender::new(1),
        })
    }

    /// Shows a request on the paired desktops. The receiver gets the first answer.
    pub fn open(&self, id: &str, title: &str, prompt: &str, expires_in: Duration) -> oneshot::Receiver<Answer> {
        let answer = self.open.insert(id, title, prompt, expires_in);
        self.announce();
        answer
    }

    pub fn close(&self, id: &str) {
        if self.open.remove(id) {
            self.announce();
        }
    }

    /// Tells the desktop apps to read the broker's state again: the open requests, the served
    /// build, and the state of the vault.
    pub fn announce(&self) {
        self.version.send_modify(|version| *version += 1);
    }
}
