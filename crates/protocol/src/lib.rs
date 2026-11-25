//! The approval protocol between the agent-vault broker and its desktop app, over iroh.
//! Each request is one bi-directional stream: the client writes one JSON `Request` and finishes,
//! the broker answers with one JSON object (`{"ok": true, ...}` or `{"ok": false, "error": ...}`).

use std::{fmt, str::FromStr};

use iroh::{EndpointId, endpoint::Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ALPN: &[u8] = b"agent-vault/approvals/1";
pub const MAX_MESSAGE: usize = 256 * 1024;
pub const MAX_DOWNLOAD: usize = 256 * 1024 * 1024;
/// The WebAuthn relying party for device passkeys. Apps are native, so no web page serves it.
pub const RP_ID: &str = "agent-vault.local";
pub const ORIGIN: &str = "https://agent-vault.local";

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Starts pairing with a one-time token from `agent-vault device add`. Without `passkey`, the
    /// device is paired at once and approves with `Approve`. With it, the answer has passkey
    /// registration options (`ceremony`, `options`) for `PairFinish`, and the device approves
    /// with `ApproveStart` and `ApproveFinish`.
    PairStart {
        token: String,
        name: String,
        #[serde(default)]
        passkey: bool,
    },
    PairFinish { token: String, ceremony: String, credential: Value },
    /// Waits up to `wait` seconds for the list to change from version `since`.
    Pending { since: u64, wait: u64 },
    Deny { id: String },
    /// Approves for a device paired without a passkey: the paired device key is the proof.
    Approve { id: String },
    /// Answers with passkey authentication options (`ceremony`, `options`).
    ApproveStart { id: String },
    ApproveFinish { ceremony: String, credential: Value },
    /// The newest finished requests first: `{"entries": [HistoryEntry]}`.
    History { limit: u32 },
    /// The desktop build the broker serves: `{"update": {"commit", "sha256", "size"}}` or `null`.
    UpdateInfo,
    /// Answers with the raw bytes of that build, not JSON.
    UpdateDownload,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Item {
    pub id: String,
    pub title: String,
    pub prompt: String,
    pub expires_in: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct HistoryEntry {
    /// Unix time in seconds.
    pub time: u64,
    pub title: String,
    pub prompt: String,
    /// `approved`, `denied`, `expired`, `error`, or `undelivered`.
    pub status: String,
    /// Who answered: `phone`, a paired device's name, `earlier approval`, or empty.
    pub by: String,
}

/// What `agent-vault device add` shows: the broker's endpoint and a one-time token.
#[derive(Debug, Clone, PartialEq)]
pub struct Ticket {
    pub broker: EndpointId,
    pub token: String,
}

impl fmt::Display for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "av1.{}.{}", self.broker, self.token)
    }
}

impl FromStr for Ticket {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.trim().splitn(3, '.');
        let (Some("av1"), Some(broker), Some(token)) = (parts.next(), parts.next(), parts.next()) else {
            return Err("This is not an agent-vault ticket (av1.…).".into());
        };
        let broker = broker.parse().map_err(|_| "The ticket has a bad broker key.".to_owned())?;
        if token.len() < 20 || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err("The ticket has a bad token.".into());
        }
        Ok(Ticket { broker, token: token.to_owned() })
    }
}

/// Sends one request on a new stream and reads the answer. Errors are the broker's `error` text.
pub async fn call(connection: &Connection, request: &Request) -> Result<Value, String> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    send.write_all(&body).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    let answer = recv.read_to_end(MAX_MESSAGE).await.map_err(|e| e.to_string())?;
    let answer: Value = serde_json::from_slice(&answer).map_err(|e| e.to_string())?;
    if answer["ok"].as_bool() == Some(true) {
        Ok(answer)
    } else {
        Err(answer["error"].as_str().unwrap_or("The broker refused the request.").to_owned())
    }
}

/// Sends one request and reads a raw answer, for `UpdateDownload`.
pub async fn fetch(connection: &Connection, request: &Request) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    send.write_all(&body).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    recv.read_to_end(MAX_DOWNLOAD).await.map_err(|e| e.to_string())
}
