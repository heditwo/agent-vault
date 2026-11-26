//! `agent-vault device add`, `list` and `remove`: the person's side of pairing. They use the
//! files that `devices` reads (`devices.json`, `device-enroll`, `endpoint-id`), in the format
//! that the `agent-vault` script used before. `devices` reads `devices.json` again on each
//! request, so a removed device loses access at once.

use std::{fs, io, path::Path};

use serde_json::{Value, json};

use crate::{files, log};

const DEVICES: &str = "devices.json";
const TICKET: &str = "device-enroll";
const ENDPOINT: &str = "endpoint-id";
const MAX_NAME: usize = 60;

/// The paired devices as `devices.json` has them. A missing or damaged file pairs nothing,
/// as in `devices`.
fn all(data_dir: &Path) -> Vec<Value> {
    fs::read_to_string(data_dir.join(DEVICES))
        .ok()
        .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok())
        .unwrap_or_default()
}

pub fn names(data_dir: &Path) -> Vec<String> {
    all(data_dir).iter().map(|device| device["name"].as_str().unwrap_or("?").to_owned()).collect()
}

/// `{name, endpoint, added, passkey}` for each paired device. `endpoint` is the start of the
/// device's key.
pub fn list(data_dir: &Path) -> Vec<Value> {
    all(data_dir)
        .iter()
        .map(|device| {
            json!({
                "name": device["name"],
                "endpoint": device["endpoint"].as_str().map(|key| key.chars().take(10).collect::<String>()),
                "added": device["created"],
                "passkey": !device["passkey"].is_null(),
            })
        })
        .collect()
}

/// The name that the ticket gives the device: letters, digits, spaces, `.`, `_` and `-`.
fn clean_name(name: &str) -> String {
    name.chars().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-')).take(MAX_NAME).collect()
}

/// Writes a new ticket in place of an older one, and returns it: `av1.<broker key>.<token>`.
pub fn new_ticket(data_dir: &Path, name: &str) -> Result<String, String> {
    let endpoint = fs::read_to_string(data_dir.join(ENDPOINT)).unwrap_or_default();
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err("The broker has no device endpoint. Look for 'devices_failed' in the broker's log.".into());
    }
    let token = format!("{}{}", files::random_id(), files::random_id());
    let name = clean_name(name);
    files::replace_private(&data_dir.join(TICKET), format!("{token}\n{name}\n").as_bytes())
        .map_err(|e| format!("Cannot save the ticket: {e}"))?;
    log::event(json!({ "event": "ticket_issued", "name": name }));
    Ok(format!("av1.{endpoint}.{token}"))
}

/// Removes each device with this name. Returns how many it removed.
pub fn remove(data_dir: &Path, name: &str) -> Result<usize, String> {
    let path = data_dir.join(DEVICES);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("Cannot read the device list: {e}")),
    };
    // A damaged list must stay as it is: an empty file would remove every device.
    let mut devices: Vec<Value> =
        serde_json::from_str(&text).map_err(|_| "The device list is damaged. Nothing was changed.".to_owned())?;
    let before = devices.len();
    devices.retain(|device| device["name"] != name);
    let removed = before - devices.len();
    if removed > 0 {
        let text = serde_json::to_string_pretty(&devices).map_err(|e| e.to_string())?;
        files::replace_private(&path, text.as_bytes()).map_err(|e| format!("Cannot save the device list: {e}"))?;
        log::event(json!({ "event": "device_removed", "name": name, "count": removed }));
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::clean_name;

    #[test]
    fn a_ticket_name_is_one_short_plain_line() {
        assert_eq!(clean_name("Windows PC"), "Windows PC");
        assert_eq!(clean_name("PC\n\u{1b}[2Jx;rm"), "PC2Jxrm");
        assert_eq!(clean_name(&"x".repeat(100)).len(), 60);
    }
}
