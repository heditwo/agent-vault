//! The approval protocol between the agent-vault broker and its desktop app, over iroh.
//! Each request is one bi-directional stream: the client writes one JSON `Request` and finishes,
//! the broker answers with one JSON object (`{"ok": true, ...}` or `{"ok": false, "error": ...}`).

use std::{fmt, str::FromStr};

use iroh::{EndpointId, endpoint::Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ALPN: &[u8] = b"agent-vault/approvals/1";
pub const MAX_MESSAGE: usize = 256 * 1024;
/// The WebAuthn relying party for device passkeys. Apps are native, so no web page serves it.
pub const RP_ID: &str = "agent-vault.local";
pub const ORIGIN: &str = "https://agent-vault.local";
/// What the broker answers to a device that is not in its list of paired devices.
pub const NOT_PAIRED: &str = "This device is not paired. Run 'agent-vault device add' and pair again.";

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
    PairFinish {
        token: String,
        ceremony: String,
        credential: Value,
    },
    /// Waits up to `wait` seconds for the list to change from version `since`. The answer has
    /// `version`, `items` ([Item]), `update` (a commit or `null`), `update_time` (the commit
    /// time of that build in Unix seconds, or `null`), and `vault`: `logged_out`,
    /// `locked` or `unlocked`. A broker older than `vault` does not send it: the state is then
    /// not known.
    Pending {
        since: u64,
        wait: u64,
    },
    Deny {
        id: String,
    },
    /// Approves for a device paired without a passkey: the paired device key is the proof.
    Approve {
        id: String,
    },
    /// Answers with passkey authentication options (`ceremony`, `options`).
    ApproveStart {
        id: String,
    },
    ApproveFinish {
        ceremony: String,
        credential: Value,
    },
    /// The newest finished requests first: `{"entries": [HistoryEntry]}`.
    History {
        limit: u32,
    },
    /// The desktop build the broker serves: `{"update": {"commit", "sha256", "size", "time"}}`
    /// or `null`. `time` is the commit time in Unix seconds. An older broker does not send it.
    UpdateInfo,
    /// Answers with the raw bytes of that build, not JSON.
    UpdateDownload,
    /// Unlocks the vault with the master password: `{}`, or the vault's error text, for example
    /// a wrong password or too many attempts. Only a paired device may send it. The password
    /// travels only inside the iroh connection, which is encrypted and authenticated end to end
    /// with the keys of the two devices. A broker older than this request answers "The request
    /// is not valid.".
    VaultUnlock {
        password: Password,
    },
    /// Removes the vault's keys from memory: `{}`. Only a paired device may send it.
    VaultLock,
    /// Removes the device that sends it from the paired devices: `{}`. A broker older than this
    /// request answers "The request is not valid.".
    Unpair,
    /// Where the broker sends push notifications for this device, through the push relay: `{}`.
    /// A new registration replaces the old one.
    RegisterPush {
        push: PushRegistration,
    },
    /// The token of a Live Activity that the device shows for the open request `id`, so the
    /// broker can show the answer on it and end it: `{}`.
    RegisterActivity {
        id: String,
        token: String,
    },
}

/// How the broker reaches a phone through the push relay. The relay sees the tokens and an
/// encrypted blob. Only the phone has the private key for `public_key`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct PushRegistration {
    /// `sandbox` for a development build, `production` for TestFlight and the App Store.
    pub environment: String,
    /// The phone's X25519 public key, base64.
    pub public_key: String,
    /// The APNs token for notifications, hexadecimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The APNs token that starts a Live Activity, hexadecimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_token: Option<String>,
}

/// A master password. `Debug` does not show it, so a log line that prints a [Request] cannot
/// hold it. Its bytes are set to zero when it is dropped.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(transparent)]
pub struct Password(String);

impl Password {
    pub fn new(password: String) -> Self {
        Password(password)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[redacted]\"")
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        wipe(std::mem::take(&mut self.0).into_bytes());
    }
}

/// Sets all the bytes of the allocation to zero, its spare capacity too, before it is freed.
/// For buffers that can hold a [Password].
pub fn wipe(mut bytes: Vec<u8>) {
    let capacity = bytes.capacity();
    bytes.clear();
    bytes.resize(capacity, 0);
    std::hint::black_box(&bytes);
}

/// The parts of a prompt, for an app that shows each one in its own place. The broker makes
/// them, so an app does not find them in `prompt`: there, text from an agent could look like
/// a site or an item.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct Parts {
    /// `password`, `card`, `identity`, `change`, `create`, `totp` or `totp_replace`.
    pub kind: String,
    /// Who asks, for example `diamondcatz …4f2a`. Empty when the caller gave no name.
    pub caller: String,
    pub host: String,
    /// The vault item, for example `GitHub (hedi)`.
    pub item: String,
    pub reason: String,
    /// What the approval gives that the other parts do not say, one short sentence each, for
    /// example `Also gives the one-time codes.`. The broker writes them. An app shows each one
    /// on a line of its own and never cuts it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Item {
    pub id: String,
    pub title: String,
    /// All of the request in one line, as the phone shows it.
    pub prompt: String,
    pub expires_in: u64,
    /// A broker older than this field does not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parts: Option<Parts>,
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
    /// An entry that an older broker wrote does not have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parts: Option<Parts>,
}

/// What `agent-vault device add` shows: the broker's endpoint and a one-time token.
#[derive(Debug, Clone, PartialEq)]
pub struct Ticket {
    pub broker: EndpointId,
    pub token: String,
}

/// The start of a broker's key in a form that a person can compare: `A1B2-C3D4-E5F6-0718`.
/// `agent-vault device add` shows it, and an app shows it before it pairs. It is the first 16
/// hexadecimal characters of the broker key in the ticket, in upper case.
pub fn fingerprint(broker: &EndpointId) -> String {
    let groups: Vec<String> =
        broker.as_bytes()[..8].chunks(2).map(|pair| format!("{:02X}{:02X}", pair[0], pair[1])).collect();
    groups.join("-")
}

/// [fingerprint] for a broker key in its text form, as a ticket and `Snapshot.broker` hold it.
pub fn fingerprint_of(broker: &str) -> Option<String> {
    broker.parse().ok().map(|broker| fingerprint(&broker))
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
        if !(20..=128).contains(&token.len())
            || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("The ticket has a bad token.".into());
        }
        Ok(Ticket { broker, token: token.to_owned() })
    }
}

/// Makes a broker's text safe to show: at most 300 characters, no control or hidden
/// characters, and each run of white space as one space. The pairing screen shows a broker's
/// error before the app trusts that broker, so the text must not change the layout or the
/// direction of what it says.
pub fn safe_text(text: &str) -> String {
    const LIMIT: usize = 300;
    let mut safe = String::with_capacity(text.len().min(LIMIT));
    let mut length = 0;
    let mut space = false;
    for c in text.chars() {
        if hidden(c) {
            continue;
        }
        if c.is_whitespace() {
            space = !safe.is_empty();
            continue;
        }
        if space && length < LIMIT {
            safe.push(' ');
            length += 1;
        }
        space = false;
        if length >= LIMIT {
            break;
        }
        safe.push(c);
        length += 1;
    }
    safe
}

fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{AD}' | '\u{61C}' | '\u{FEFF}')
        || ('\u{200B}'..='\u{200F}').contains(&c)
        || ('\u{2028}'..='\u{202E}').contains(&c)
        || ('\u{2060}'..='\u{206F}').contains(&c)
        || ('\u{FFF9}'..='\u{FFFB}').contains(&c)
        || ('\u{E0000}'..='\u{E007F}').contains(&c)
}

/// Sends one request on a new stream and reads the answer. Errors are the broker's `error` text.
pub async fn call(connection: &Connection, request: &Request) -> Result<Value, String> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    let written = send.write_all(&body).await;
    wipe(body);
    written.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    let answer = recv.read_to_end(MAX_MESSAGE).await.map_err(|e| e.to_string())?;
    let answer: Value = serde_json::from_slice(&answer).map_err(|e| e.to_string())?;
    if answer["ok"].as_bool() == Some(true) {
        Ok(answer)
    } else {
        Err(safe_text(answer["error"].as_str().unwrap_or("The broker refused the request.")))
    }
}

/// Sends one request and reads a raw answer, for `UpdateDownload`, at most `limit` bytes.
pub async fn fetch(connection: &Connection, request: &Request, limit: usize) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    send.write_all(&body).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    recv.read_to_end(limit).await.map_err(|e| e.to_string())
}
