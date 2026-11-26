//! The devices that may answer requests, and the one-time ticket that adds a device.

use std::{fs, path::PathBuf, time::Duration};

use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use webauthn_rs::prelude::Passkey;

use crate::{files, log};

const TICKET_LIFETIME: Duration = Duration::from_secs(600);
const MIN_TOKEN_LENGTH: usize = 20;
const MAX_NAME: usize = 60;
const DEFAULT_NAME: &str = "device";
pub const BAD_TICKET: &str = "This ticket is not valid or expired. Run 'agent-vault device add' again.";

#[derive(Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    pub endpoint: EndpointId,
    created: String,
    #[serde(default)]
    pub passkey: Option<Passkey>,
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
            let _ = fs::remove_file(&path);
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
        let mut devices = self.all();
        devices.retain(|device| device.endpoint != endpoint);
        devices.push(Device { name: name.to_owned(), endpoint, created: log::timestamp(), passkey });
        self.save(&devices).map_err(|e| format!("Could not save the device: {e}"))?;
        let _ = fs::remove_file(self.ticket_file());
        log::event(
            json!({ "event": "device_added", "name": name, "endpoint": endpoint.fmt_short().to_string(), "method": method }),
        );
        Ok(())
    }

    /// Saves a passkey after use: its signature counter changed.
    pub async fn update_passkey(&self, endpoint: EndpointId, update: impl Fn(&mut Passkey)) {
        let _guard = self.change.lock().await;
        let mut devices = self.all();
        for device in devices.iter_mut().filter(|device| device.endpoint == endpoint) {
            if let Some(passkey) = device.passkey.as_mut() {
                update(passkey);
            }
        }
        let _ = self.save(&devices);
    }
}

/// The name for a new device: the one from the ticket, or else the one the device sent.
pub fn device_name(from_ticket: Option<String>, from_device: &str) -> String {
    let from_device: String = crate::prompt::clean(from_device, MAX_NAME);
    from_ticket
        .filter(|name| name != DEFAULT_NAME)
        .or(Some(from_device).filter(|name| !name.is_empty()))
        .unwrap_or_else(|| DEFAULT_NAME.to_owned())
}

/// Compares in a time that does not depend on where the first difference is.
fn same_bytes(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |difference, (a, b)| difference | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn devices(name: &str) -> PairedDevices {
        let dir = std::env::temp_dir().join(format!("agent-vault-paired-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        PairedDevices::load(dir.join("devices.json"))
    }

    #[test]
    fn a_ticket_needs_the_exact_token() {
        let paired = devices("token");
        let token = "abcdefghijklmnopqrstuvwxyz012345";
        fs::write(paired.ticket_file(), format!("{token}\nWindows PC\n")).unwrap();

        assert_eq!(paired.check_ticket(token), Some(Some("Windows PC".to_owned())));
        assert_eq!(paired.check_ticket("abcdefghijklmnopqrstuvwxyz012346"), None);
        assert_eq!(paired.check_ticket(&token[..31]), None);
        assert_eq!(paired.check_ticket(""), None);
    }

    #[test]
    fn a_short_or_missing_ticket_pairs_nothing() {
        let paired = devices("short");
        assert_eq!(paired.check_ticket("abcdefghijklmnopqrstuvwxyz012345"), None, "no ticket file");

        fs::write(paired.ticket_file(), "short\n").unwrap();
        assert_eq!(paired.check_ticket("short"), None, "a token under 20 characters is never valid");
        fs::write(paired.ticket_file(), "\n").unwrap();
        assert_eq!(paired.check_ticket(""), None);
    }

    #[test]
    fn the_device_name_comes_from_the_ticket_first() {
        assert_eq!(device_name(Some("Windows PC".into()), "DESKTOP-1"), "Windows PC");
        assert_eq!(device_name(None, "  DESKTOP-1\n"), "DESKTOP-1");
        assert_eq!(device_name(Some("device".into()), ""), "device");
        assert_eq!(device_name(None, &"x".repeat(100)).len(), 60);
    }

    #[test]
    fn a_damaged_file_pairs_no_device() {
        let paired = devices("damaged");
        fs::write(&paired.file, "{ not json").unwrap();
        assert!(paired.all().is_empty());
    }
}
