//! The vault's files in the data directory. With them, the broker unlocks again after a restart
//! without a new login, and finds items without the network. Each file is JSON, has mode 0600,
//! and is replaced in one step:
//!
//! - `account.json`: `{ "server", "email", "device_id" }`. The device ID is a UUID v4 that
//!   identifies this broker to the server. The broker makes it one time and keeps it.
//! - `session.json`: `{ "refresh_token", "kdf", "iterations", "memory", "parallelism",
//!   "protected_key" }`. `protected_key` is the vault key, encrypted with a key that only the
//!   master password gives.
//! - `vault-cache.json`: `{ "protected_private_key", "org_keys", "entries" }`: the account's
//!   encrypted private key, the organization keys (encrypted with that private key), and the
//!   items from the last sync as `rbw::db::Entry`. Each name and value in an item is still
//!   encrypted.
//!
//! No file holds the master password, a key that is not encrypted, or a decrypted item. The
//! refresh token is a credential: with it, a program can get the encrypted vault from the
//! server and change or delete items, but it cannot read them.

use std::{collections::HashMap, io, path::PathBuf};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;

use crate::{files, log};

pub const ACCOUNT: &str = "account.json";
pub const SESSION: &str = "session.json";
pub const CACHE: &str = "vault-cache.json";

#[derive(Serialize, Deserialize, Clone)]
pub struct Account {
    pub server: String,
    pub email: String,
    pub device_id: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Session {
    pub refresh_token: String,
    pub kdf: rbw::api::KdfType,
    pub iterations: u32,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
    pub protected_key: String,
}

#[derive(Serialize, Deserialize)]
pub struct Cache {
    pub protected_private_key: String,
    pub org_keys: HashMap<String, String>,
    pub entries: Vec<rbw::db::Entry>,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Store { dir }
    }

    /// `None` when the file is missing. A file that cannot be read also gives `None`, and the
    /// log says why: the person can log in again.
    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Option<T> {
        let path = self.dir.join(name);
        let text = match std::fs::read(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => {
                log::event(json!({ "event": "state_error", "file": name, "error": e.to_string() }));
                return None;
            }
        };
        serde_json::from_slice(&text)
            .inspect_err(|e| log::event(json!({ "event": "state_error", "file": name, "error": e.to_string() })))
            .ok()
    }

    pub fn save<T: Serialize>(&self, name: &str, value: &T) -> io::Result<()> {
        files::create_private_dir(&self.dir)?;
        files::replace_private(&self.dir.join(name), &serde_json::to_vec(value)?)
    }
}
