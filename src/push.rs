//! Push notifications and Live Activities for the iPhone app, through the push relay. Each
//! request goes to the relay encrypted for one phone, so the relay and Apple see only a blob.
//!
//! Version 2 of the message. The broker signs `"agent-vault push v2" || 0 || kind || 0 || body`
//! with its iroh key (Ed25519), where `kind` is the relay's `type`. The phone knows that key
//! from the ticket, so it accepts only messages from the broker that it is paired with, and
//! only as the kind that they arrived as. The plaintext is `signature (64) || body`.
//!
//! The encryption: an X25519 key agreement between a new key for each message and the phone's
//! key, HKDF-SHA256 over the shared secret, then AES-256-GCM. The message is
//! `ephemeral public key (32) || nonce (12) || ciphertext || tag (16)`, in base64. The phone
//! opens it with CryptoKit.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use agent_vault_protocol::{Parts, PushRegistration};
use curve25519_dalek::montgomery::MontgomeryPoint;
use iroh::SecretKey;
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{devices::PairedDevices, log};

const INFO: &[u8] = b"agent-vault push v2";
/// How long the result stays on the lock screen after an answer.
const RESULT_SHOWN: u64 = 6;
/// How long APNs keeps a Live Activity end for a phone that is offline.
const END_KEPT: u64 = 60;
/// How long APNs keeps a notice. The phone also refuses a notice that is older.
const NOTICE_KEPT: u64 = 86400;
/// A real phone sends one token for each Live Activity, and a token can change a few times.
const MAX_ACTIVITIES: usize = 8;
/// The relay takes at most 3000 base64 characters (2250 bytes). The rest of a notice, with the
/// signature and the encryption, is less than 200 bytes.
const MAX_NOTICE_BYTES: usize = 1800;

pub fn seal(recipient: &[u8; 32], plaintext: &[u8]) -> Result<String, String> {
    let mut secret = [0u8; 32];
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut secret).and_then(|()| getrandom::getrandom(&mut nonce)).map_err(|e| e.to_string())?;
    let ephemeral = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
    let shared = MontgomeryPoint(*recipient).mul_clamped(secret).to_bytes();
    if shared == [0u8; 32] {
        return Err("The phone's push key is not valid.".into());
    }
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&ephemeral);
    salt[32..].copy_from_slice(recipient);
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &shared).expand(INFO, &mut key).map_err(|e| e.to_string())?;
    let sealed = Aes256Gcm::new(&key.into()).encrypt(&nonce.into(), plaintext).map_err(|e| e.to_string())?;
    let mut message = Vec::with_capacity(44 + sealed.len());
    message.extend_from_slice(&ephemeral);
    message.extend_from_slice(&nonce);
    message.extend_from_slice(&sealed);
    Ok(rbw::base64::encode(message))
}

/// `signature || body`, where the signature covers the version, the kind and the body.
fn signed(key: &SecretKey, kind: &str, body: &[u8]) -> Vec<u8> {
    let mut covered = Vec::with_capacity(INFO.len() + kind.len() + body.len() + 2);
    covered.extend_from_slice(INFO);
    covered.push(0);
    covered.extend_from_slice(kind.as_bytes());
    covered.push(0);
    covered.extend_from_slice(body);
    let mut plaintext = Vec::with_capacity(64 + body.len());
    plaintext.extend_from_slice(&key.sign(&covered).to_bytes());
    plaintext.extend_from_slice(body);
    plaintext
}

pub fn public_key(text: &str) -> Option<[u8; 32]> {
    rbw::base64::decode(text.trim()).ok()?.try_into().ok()
}

/// What the phone decrypts: enough to show the request without the app.
#[derive(Serialize)]
struct Message<'a> {
    id: &'a str,
    title: &'a str,
    parts: &'a Parts,
    /// Unix seconds.
    opened: u64,
    expires: u64,
    /// `open`, or the answer: `approved`, `denied`, `expired`.
    status: &'a str,
    by: &'a str,
}

/// A request that the phones show, to end its Live Activities after the answer.
struct Shown {
    title: String,
    parts: Parts,
    opened: u64,
    expires: u64,
    /// The Live Activity tokens that the phones sent for it.
    activities: Vec<(PushRegistration, String)>,
}

pub struct Push {
    http: reqwest::Client,
    relay: Option<String>,
    /// The broker's iroh key. Set when the device server loads it: until then, and if it cannot
    /// be loaded, no push goes out.
    key: OnceLock<SecretKey>,
    /// Where a token that APNs no longer knows is removed.
    paired: Arc<PairedDevices>,
    shown: Mutex<HashMap<String, Shown>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

impl Push {
    pub fn new(http: reqwest::Client, relay: Option<String>, paired: Arc<PairedDevices>) -> Self {
        Push { http, relay, key: OnceLock::new(), paired, shown: Mutex::default() }
    }

    pub fn set_key(&self, key: SecretKey) {
        let _ = self.key.set(key);
    }

    /// The relay and the key, or `None` when no push can go out.
    fn sender(&self) -> Option<(String, &SecretKey)> {
        let relay = self.relay.clone()?;
        match self.key.get() {
            Some(key) => Some((relay, key)),
            None => {
                log::event(json!({ "event": "push_failed", "error": "The broker has no iroh key to sign with." }));
                None
            }
        }
    }

    /// The sealed message for one phone, signed for `kind`.
    fn sealed(key: &SecretKey, phone: &PushRegistration, kind: &str, body: &[u8]) -> Option<String> {
        seal(&public_key(&phone.public_key)?, &signed(key, kind, body)).ok()
    }

    /// Sends a new request to each phone: a Live Activity where the phone gave a token to start
    /// one, else a notification. Not both: the notification would only repeat the card.
    pub fn opened(&self, id: &str, title: &str, parts: &Parts, expires_in: Duration, phones: Vec<PushRegistration>) {
        let opened = now();
        let expires = opened + expires_in.as_secs();
        self.shown.lock().unwrap().insert(
            id.to_owned(),
            Shown { title: title.to_owned(), parts: parts.clone(), opened, expires, activities: Vec::new() },
        );
        let Some((relay, key)) = self.sender() else { return };
        let message = Message { id, title, parts, opened, expires, status: "open", by: "" };
        let Ok(body) = serde_json::to_vec(&message) else { return };
        for phone in phones {
            let (token, kind) = match (&phone.start_token, &phone.token) {
                (Some(token), _) => (token, "liveactivity"),
                (None, Some(token)) => (token, "alert"),
                (None, None) => continue,
            };
            let Some(data) = Self::sealed(key, &phone, kind, &body) else { continue };
            let mut request = json!({
                "token": token, "environment": phone.environment, "type": kind, "data": data, "expires": expires,
            });
            if kind == "liveactivity" {
                request["event"] = "start".into();
                request["stale"] = expires.into();
            }
            self.send(&relay, request, Some(token.clone()));
        }
    }

    /// Keeps the token of a Live Activity that a phone started for this request.
    pub fn activity(&self, id: &str, phone: PushRegistration, token: String) {
        if let Some(shown) = self.shown.lock().unwrap().get_mut(id) {
            shown.activities.retain(|(_, known)| *known != token);
            shown.activities.push((phone, token));
            if shown.activities.len() > MAX_ACTIVITIES {
                shown.activities.remove(0);
            }
        }
    }

    /// Shows the answer on the Live Activities of the request, then ends them.
    pub fn closed(&self, id: &str, status: &str, by: &str) {
        let Some(shown) = self.shown.lock().unwrap().remove(id) else { return };
        if shown.activities.is_empty() {
            return;
        }
        let Some((relay, key)) = self.sender() else { return };
        let message = Message {
            id,
            title: &shown.title,
            parts: &shown.parts,
            opened: shown.opened,
            expires: shown.expires,
            status,
            by,
        };
        let Ok(body) = serde_json::to_vec(&message) else { return };
        for (phone, token) in shown.activities {
            let Some(data) = Self::sealed(key, &phone, "liveactivity", &body) else { continue };
            let now = now();
            // A Live Activity token is not in devices.json, so a 410 for it removes nothing.
            self.send(
                &relay,
                json!({
                    "token": token, "environment": phone.environment, "type": "liveactivity",
                    "event": "end", "data": data, "dismiss": now + RESULT_SHOWN, "expires": now + END_KEPT,
                }),
                None,
            );
        }
    }

    /// A message from the broker to the person, for example about a change that was not saved.
    pub fn notice(&self, text: &str, phones: Vec<PushRegistration>) {
        if phones.iter().all(|phone| phone.token.is_none()) {
            return;
        }
        let Some((relay, key)) = self.sender() else { return };
        let sent = now();
        let Ok(body) = serde_json::to_vec(&json!({ "notice": shortened(text), "sent": sent })) else { return };
        for phone in phones {
            let Some(token) = &phone.token else { continue };
            let Some(data) = Self::sealed(key, &phone, "notice", &body) else { continue };
            self.send(
                &relay,
                json!({
                    "token": token, "environment": phone.environment, "type": "notice", "data": data,
                    "expires": sent + NOTICE_KEPT,
                }),
                Some(token.clone()),
            );
        }
    }

    /// `saved` is the token as devices.json has it, removed there when the relay answers 410.
    fn send(&self, relay: &str, body: Value, saved: Option<String>) {
        let (http, url) = (self.http.clone(), format!("{}/v1/push", relay.trim_end_matches('/')));
        let paired = self.paired.clone();
        tokio::spawn(async move {
            let kind = format!(
                "{}{}",
                body["type"].as_str().unwrap_or(""),
                body["event"].as_str().map(|e| format!(":{e}")).unwrap_or_default()
            );
            match http.post(&url).json(&body).send().await {
                Ok(answer) if answer.status().is_success() => {}
                Ok(answer) if answer.status() == StatusCode::GONE => {
                    log::event(json!({ "event": "push_failed", "kind": kind, "status": 410 }));
                    if let Some(token) = saved {
                        paired.forget_push_token(&token).await;
                    }
                }
                Ok(answer) => {
                    let status = answer.status().as_u16();
                    let reason =
                        answer.json::<Value>().await.ok().and_then(|b| b["reason"].as_str().map(str::to_owned));
                    log::event(json!({ "event": "push_failed", "kind": kind, "status": status, "reason": reason }));
                }
                Err(e) => log::event(json!({ "event": "push_failed", "kind": kind, "error": e.to_string() })),
            }
        });
    }
}

/// The notice in at most `MAX_NOTICE_BYTES` of JSON text, with `…` at the end when it is cut.
fn shortened(text: &str) -> String {
    let size = |c: char| serde_json::to_string(&c).map_or(6, |json| json.len() - 2);
    if text.chars().map(size).sum::<usize>() <= MAX_NOTICE_BYTES {
        return text.to_owned();
    }
    let mut used = '…'.len_utf8();
    let mut kept: String = text
        .chars()
        .take_while(|&c| {
            used += size(c);
            used <= MAX_NOTICE_BYTES
        })
        .collect();
    kept.push('…');
    kept
}
