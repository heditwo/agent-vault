//! The devices that may answer requests, and the one-time ticket that adds a device. Each change
//! to `devices.json` or to the ticket goes through one lock, so a pairing, a removal and a
//! passkey update at the same time cannot lose one another.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use agent_vault_protocol::PushRegistration;
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use webauthn_rs::prelude::Passkey;

use crate::{files, log};

const TICKET_LIFETIME: Duration = Duration::from_secs(600);
const MIN_TOKEN_LENGTH: usize = 20;
const MAX_NAME: usize = 60;
const DEFAULT_NAME: &str = "device";
/// The values that the history shows for who answered. A device name must not look like one of
/// them: the broker writes `earlier approval` and `vault lock` in `by`, and the desktop and
/// iPhone apps show a device named `phone` as "on the phone".
const RESERVED_NAMES: [&str; 3] = ["phone", "earlier approval", "vault lock"];
pub const BAD_TICKET: &str = "This ticket is not valid or expired. Run 'agent-vault device add' again.";

#[derive(Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    pub endpoint: EndpointId,
    created: String,
    #[serde(default)]
    pub passkey: Option<Passkey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push: Option<PushRegistration>,
}

/// What the person sees of a paired device.
pub struct PairedInfo {
    pub name: String,
    pub endpoint: EndpointId,
    pub created: String,
    pub passkey: bool,
}

pub struct PairedDevices {
    file: PathBuf,
    /// One change to the file at a time.
    change: tokio::sync::Mutex<()>,
}

impl PairedDevices {
    pub fn load(file: PathBuf) -> Self {
        PairedDevices { file, change: tokio::sync::Mutex::new(()) }
    }

    /// Reads the file each time: `agent-vault device remove` changes it while the broker runs,
    /// and a removed device must lose access at once. A file that cannot be read pairs nothing.
    pub fn all(&self) -> Vec<Device> {
        fs::read_to_string(&self.file).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
    }

    pub fn find(&self, endpoint: EndpointId) -> Option<Device> {
        self.all().into_iter().find(|device| device.endpoint == endpoint)
    }

    /// The list on disk. A file that is missing or empty pairs nothing: there is no device to
    /// lose. A file that is damaged must not become an empty list: the next save would lose every
    /// device.
    fn read(&self) -> Result<Vec<Device>, String> {
        let text = match fs::read_to_string(&self.file) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("Cannot read the device list: {e}")),
        };
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&text).map_err(|_| "The device list is damaged. Nothing was changed.".to_owned())
    }

    fn save(&self, devices: &[Device]) -> std::io::Result<()> {
        files::replace_private(&self.file, serde_json::to_string_pretty(devices)?.as_bytes())
    }

    fn ticket_file(&self) -> PathBuf {
        self.file.with_file_name("device-enroll")
    }

    /// Checks the token of a ticket from `agent-vault device add`. Returns the name that the
    /// person gave the device there, if any.
    pub fn check_ticket(&self, token: &str) -> Option<Option<String>> {
        let path = self.ticket_file();
        let age = fs::metadata(&path).ok()?.modified().ok()?.elapsed().ok()?;
        if age > TICKET_LIFETIME {
            return None;
        }
        let text = fs::read_to_string(&path).ok()?;
        let mut lines = text.lines();
        let expected = lines.next()?.trim();
        if expected.len() < MIN_TOKEN_LENGTH || !same_bytes(expected, token) {
            return None;
        }
        Some(
            lines
                .next()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(|name| name.chars().take(MAX_NAME).collect()),
        )
    }

    /// Adds the device, in place of an older entry for the same key. The ticket is checked and
    /// removed under the same lock, so one ticket pairs one device.
    pub async fn add(
        &self,
        token: &str,
        endpoint: EndpointId,
        name: &str,
        passkey: Option<Passkey>,
    ) -> Result<(), String> {
        let method = if passkey.is_some() { "passkey" } else { "click" };
        let _guard = self.change.lock().await;
        if self.check_ticket(token).is_none() {
            return Err(BAD_TICKET.into());
        }
        let mut devices = self.read()?;
        devices.retain(|device| device.endpoint != endpoint);
        let name = unique_name(name, &devices);
        devices.push(Device { name: name.clone(), endpoint, created: log::timestamp(), passkey, push: None });
        self.save(&devices).map_err(|e| format!("Could not save the device: {e}"))?;
        remove_ticket(&self.ticket_file());
        log::event(
            json!({ "event": "device_added", "name": name, "endpoint": endpoint.fmt_short().to_string(), "method": method }),
        );
        Ok(())
    }

    pub fn info(&self) -> Vec<PairedInfo> {
        self.all()
            .into_iter()
            .map(|device| PairedInfo {
                name: device.name,
                endpoint: device.endpoint,
                created: device.created,
                passkey: device.passkey.is_some(),
            })
            .collect()
    }

    /// Writes a new ticket token in place of an older one, and returns it. Under the lock, so
    /// that a pairing that uses up the older ticket does not remove this one.
    pub async fn issue_ticket(&self, name: &str) -> Result<String, String> {
        let token = format!("{}{}", files::random_id(), files::random_id());
        let name = ticket_name(name);
        let _guard = self.change.lock().await;
        files::replace_private(&self.ticket_file(), format!("{token}\n{name}\n").as_bytes())
            .map_err(|e| format!("Cannot save the ticket: {e}"))?;
        log::event(json!({ "event": "ticket_issued", "name": name }));
        Ok(token)
    }

    /// Removes each device with this name. Returns how many it removed.
    pub async fn remove(&self, name: &str) -> Result<usize, String> {
        self.remove_where(|device| device.name == name).await
    }

    /// Removes each device that `gone` names. Returns how many it removed.
    pub async fn remove_where(&self, gone: impl Fn(&Device) -> bool) -> Result<usize, String> {
        let _guard = self.change.lock().await;
        // A damaged list must stay as it is: an empty file would remove every device.
        let mut devices = self.read()?;
        let before = devices.len();
        let name = devices.iter().find(|device| gone(device)).map(|device| device.name.clone());
        devices.retain(|device| !gone(device));
        let removed = before - devices.len();
        if let Some(name) = name {
            self.save(&devices).map_err(|e| format!("Cannot save the device list: {e}"))?;
            log::event(json!({ "event": "device_removed", "name": name, "count": removed }));
        }
        Ok(removed)
    }

    /// Removes every device. A damaged file goes aside, so that a damaged device list does not
    /// block the logout.
    pub async fn remove_all(&self) -> Result<usize, String> {
        let _guard = self.change.lock().await;
        // The ticket goes first: when the list cannot be saved, no ticket may pair a device
        // after the logout.
        remove_ticket(&self.ticket_file());
        let removed = match self.read() {
            Ok(devices) => {
                let removed = devices.len();
                if removed > 0 {
                    self.save(&[]).map_err(|e| format!("Cannot save the device list: {e}"))?;
                    log::event(json!({ "event": "device_removed", "name": "all", "count": removed }));
                }
                removed
            }
            Err(error) => {
                let damaged = self.file.with_file_name("devices.json.damaged");
                let _ = fs::remove_file(&damaged);
                let moved = fs::rename(&self.file, &damaged);
                log::event(json!({ "event": "device_list_damaged", "error": error, "moved": moved.is_ok() }));
                0
            }
        };
        Ok(removed)
    }

    /// Saves where the broker sends this device's push notifications.
    pub async fn set_push(&self, endpoint: EndpointId, push: PushRegistration) -> Result<(), String> {
        let _guard = self.change.lock().await;
        let mut devices = self.read()?;
        let device =
            devices.iter_mut().find(|device| device.endpoint == endpoint).ok_or(agent_vault_protocol::NOT_PAIRED)?;
        device.push = Some(push);
        self.save(&devices).map_err(|e| format!("Cannot save the device list: {e}"))
    }

    /// Removes a push token that APNs no longer knows, as the relay asks. A registration with no
    /// token left is removed.
    pub async fn forget_push_token(&self, token: &str) {
        let _guard = self.change.lock().await;
        let Ok(mut devices) = self.read() else { return };
        let mut changed = Vec::new();
        for device in &mut devices {
            let Some(push) = device.push.as_mut() else { continue };
            let removed = push.token.take_if(|known| known == token).is_some()
                | push.start_token.take_if(|known| known == token).is_some();
            if removed {
                if push.token.is_none() && push.start_token.is_none() {
                    device.push = None;
                }
                changed.push(device.name.clone());
            }
        }
        if changed.is_empty() {
            return;
        }
        match self.save(&devices) {
            Ok(()) => log::event(json!({ "event": "push_token_removed", "devices": changed })),
            Err(e) => log::event(json!({ "event": "push_token_remove_failed", "error": e.to_string() })),
        }
    }

    /// Saves a passkey after use: its signature counter changed.
    pub async fn update_passkey(&self, endpoint: EndpointId, update: impl Fn(&mut Passkey)) {
        let _guard = self.change.lock().await;
        let Ok(mut devices) = self.read() else { return };
        for device in devices.iter_mut().filter(|device| device.endpoint == endpoint) {
            if let Some(passkey) = device.passkey.as_mut() {
                update(passkey);
            }
        }
        let _ = self.save(&devices);
    }
}

/// A name that no other device has and that the broker does not use itself. Two devices with
/// one name cannot be told apart, and `device remove NAME` would remove both.
fn unique_name(name: &str, devices: &[Device]) -> String {
    let taken = |candidate: &str| {
        devices.iter().any(|device| device.name.to_lowercase() == candidate.to_lowercase())
            || RESERVED_NAMES.iter().any(|reserved| *reserved == candidate.to_lowercase())
    };
    let name: String = name.chars().take(MAX_NAME).collect();
    if !taken(&name) {
        return name;
    }
    for count in 2.. {
        let suffix = format!(" ({count})");
        let room = MAX_NAME.saturating_sub(suffix.chars().count());
        let mut candidate: String = name.chars().take(room).collect();
        candidate.push_str(&suffix);
        if !taken(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Removes the used ticket, so that one ticket pairs one device. When the file cannot be
/// removed, an empty file in its place makes the token useless.
fn remove_ticket(path: &Path) {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => clear_ticket(path, &e),
        _ => {}
    }
}

fn clear_ticket(path: &Path, error: &io::Error) {
    let cleared = files::replace_private(path, b"").is_ok();
    log::event(json!({ "event": "ticket_remove_failed", "error": error.to_string(), "cleared": cleared }));
}

/// The name for a new device: the one from the ticket, or else the one the device sent.
pub fn device_name(from_ticket: Option<String>, from_device: &str) -> String {
    let from_device: String = crate::prompt::clean(from_device, MAX_NAME);
    from_ticket
        .filter(|name| name != DEFAULT_NAME)
        .or(Some(from_device).filter(|name| !name.is_empty()))
        .unwrap_or_else(|| DEFAULT_NAME.to_owned())
}

/// The name that a ticket gives the device: letters, digits, spaces, `.`, `_` and `-`.
fn ticket_name(name: &str) -> String {
    name.chars().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-')).take(MAX_NAME).collect()
}

/// Compares in a time that does not depend on where the first difference is.
fn same_bytes(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |difference, (a, b)| difference | (a ^ b)) == 0
}
