//! Push notifications and Live Activities for the iPhone app, through the push relay. Each
//! request goes to the relay encrypted for one phone, so the relay and Apple see only a blob.
//!
//! The encryption: an X25519 key agreement between a new key for each message and the phone's
//! key, HKDF-SHA256 over the shared secret, then AES-256-GCM. The message is
//! `ephemeral public key (32) || nonce (12) || ciphertext || tag (16)`, in base64. The phone
//! opens it with CryptoKit.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use agent_vault_protocol::{Parts, PushRegistration};
use curve25519_dalek::montgomery::MontgomeryPoint;
use serde::Serialize;
use serde_json::{Value, json};

use crate::log;

const INFO: &[u8] = b"agent-vault push v1";
/// How long the result stays on the lock screen after an answer.
const RESULT_SHOWN: u64 = 6;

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
    shown: Mutex<HashMap<String, Shown>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

impl Push {
    pub fn new(http: reqwest::Client, relay: Option<String>) -> Self {
        Push { http, relay, shown: Mutex::default() }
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
        let Some(relay) = self.relay.clone() else { return };
        let message = Message { id, title, parts, opened, expires, status: "open", by: "" };
        let Ok(plaintext) = serde_json::to_vec(&message) else { return };
        for phone in phones {
            let Some(key) = public_key(&phone.public_key) else { continue };
            let Ok(data) = seal(&key, &plaintext) else { continue };
            let base = json!({ "environment": phone.environment, "data": data });
            if let Some(token) = &phone.start_token {
                let start = json!({ "token": token, "type": "liveactivity", "event": "start", "stale": expires });
                self.send(&relay, merged(&base, start));
            } else if let Some(token) = &phone.token {
                self.send(&relay, merged(&base, json!({ "token": token, "type": "alert" })));
            }
        }
    }

    /// Keeps the token of a Live Activity that a phone started for this request.
    pub fn activity(&self, id: &str, phone: PushRegistration, token: String) {
        if let Some(shown) = self.shown.lock().unwrap().get_mut(id) {
            shown.activities.retain(|(_, known)| *known != token);
            shown.activities.push((phone, token));
        }
    }

    /// Shows the answer on the Live Activities of the request, then ends them.
    pub fn closed(&self, id: &str, status: &str, by: &str) {
        let Some(shown) = self.shown.lock().unwrap().remove(id) else { return };
        let Some(relay) = self.relay.clone() else { return };
        let message = Message {
            id,
            title: &shown.title,
            parts: &shown.parts,
            opened: shown.opened,
            expires: shown.expires,
            status,
            by,
        };
        let Ok(plaintext) = serde_json::to_vec(&message) else { return };
        for (phone, token) in shown.activities {
            let Some(data) = public_key(&phone.public_key).and_then(|key| seal(&key, &plaintext).ok()) else {
                continue;
            };
            self.send(
                &relay,
                json!({
                    "token": token, "environment": phone.environment, "type": "liveactivity",
                    "event": "end", "data": data, "dismiss": now() + RESULT_SHOWN,
                }),
            );
        }
    }

    /// A message from the broker to the person, for example about a change that was not saved.
    pub fn notice(&self, text: &str, phones: Vec<PushRegistration>) {
        let Some(relay) = self.relay.clone() else { return };
        let Ok(plaintext) = serde_json::to_vec(&json!({ "notice": text })) else { return };
        for phone in phones {
            let Some(token) = &phone.token else { continue };
            let Some(data) = public_key(&phone.public_key).and_then(|key| seal(&key, &plaintext).ok()) else {
                continue;
            };
            self.send(
                &relay,
                json!({ "token": token, "environment": phone.environment, "type": "notice", "data": data }),
            );
        }
    }

    fn send(&self, relay: &str, body: Value) {
        let (http, url) = (self.http.clone(), format!("{}/v1/push", relay.trim_end_matches('/')));
        tokio::spawn(async move {
            let kind = format!(
                "{}{}",
                body["type"].as_str().unwrap_or(""),
                body["event"].as_str().map(|e| format!(":{e}")).unwrap_or_default()
            );
            match http.post(&url).json(&body).send().await {
                Ok(answer) if answer.status().is_success() => {}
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

fn merged(base: &Value, extra: Value) -> Value {
    let mut body = base.clone();
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    body
}

#[cfg(test)]
mod tests {
    use aes_gcm::aead::Aead;

    use super::*;

    /// What the phone does with CryptoKit.
    fn open(secret: [u8; 32], message: &str) -> Vec<u8> {
        let bytes = rbw::base64::decode(message).unwrap();
        let (ephemeral, rest) = bytes.split_at(32);
        let (nonce, sealed) = rest.split_at(12);
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        let shared = MontgomeryPoint(ephemeral.try_into().unwrap()).mul_clamped(secret).to_bytes();
        let salt = [ephemeral, &public[..]].concat();
        let mut key = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &shared).expand(INFO, &mut key).unwrap();
        Aes256Gcm::new(&key.into()).decrypt(nonce.into(), sealed).unwrap()
    }

    #[test]
    fn only_the_phone_opens_a_message_and_each_one_is_different() {
        let secret = [7u8; 32];
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        let first = seal(&public, b"github.com").unwrap();
        assert_eq!(open(secret, &first), b"github.com");
        assert_ne!(seal(&public, b"github.com").unwrap(), first, "a new key and nonce each time");
        assert!(std::panic::catch_unwind(|| open([8u8; 32], &first)).is_err(), "another key cannot open it");
        assert!(seal(&[0u8; 32], b"x").is_err(), "a weak key is refused");
    }

    #[test]
    fn a_long_request_still_fits_the_relay_limit() {
        let parts = Parts {
            kind: "password".into(),
            caller: "c".repeat(46),
            host: "h".repeat(64),
            item: "i".repeat(90),
            reason: "r".repeat(160),
        };
        let message = Message {
            id: &"0".repeat(24),
            title: "Agent wants to REPLACE a TOTP key",
            parts: &parts,
            opened: u64::MAX,
            expires: u64::MAX,
            status: "open",
            by: "",
        };
        let sealed = seal(&[9u8; 32], &serde_json::to_vec(&message).unwrap()).unwrap();
        assert!(sealed.len() < 3000, "{}", sealed.len());
    }

    #[test]
    fn a_public_key_is_32_bytes_of_base64() {
        assert_eq!(public_key(&rbw::base64::encode([1u8; 32])), Some([1u8; 32]));
        assert_eq!(public_key("AAAA"), None);
        assert_eq!(public_key("not base64!"), None);
    }
}
