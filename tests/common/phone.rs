//! The person's iPhone as the broker sees it: a paired device named `phone` that lists the open
//! requests over iroh and answers them, as the iPhone app does. The same server stands in for
//! the push relay, so a test also sees what the broker sends to the phone.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use agent_vault_protocol::{ALPN, PushRegistration, Request, call};
use axum::{Json, Router, extract::State, routing::post};
use iroh::{Endpoint, EndpointAddr, SecretKey, endpoint::presets};
use serde_json::{Value, json};

/// What the person does with a request on the phone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phone {
    Approves,
    Denies,
    /// The request stays open until the test answers it, or it expires.
    Waits,
}

#[derive(Clone, Debug)]
pub struct Prompt {
    pub id: String,
    pub title: String,
    pub prompt: String,
    /// `pending`, the answer the phone gave, or `closed` when another device answered.
    pub status: String,
    sent: bool,
}

/// The phone's push key, as in the app's keychain.
const PUSH_SECRET: [u8; 32] = [42; 32];

pub struct FakePhone {
    mode: Mutex<Phone>,
    pub prompts: Mutex<Vec<Prompt>>,
    /// What the broker sent to the push relay.
    pub pushes: Mutex<Vec<Value>>,
}

impl FakePhone {
    pub fn set_phone(&self, mode: Phone) {
        *self.mode.lock().unwrap() = mode;
    }

    pub fn prompts(&self) -> Vec<Prompt> {
        self.prompts.lock().unwrap().clone()
    }

    pub fn last_prompt(&self) -> Prompt {
        self.prompts().last().cloned().expect("a prompt reached the phone")
    }

    /// Waits until the phone shows `count` prompts.
    pub async fn wait_for_prompts(&self, count: usize) {
        for _ in 0..200 {
            if self.prompts.lock().unwrap().len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the phone did not get {count} prompt(s)");
    }

    /// Waits until the last prompt left the phone because another device answered it.
    pub async fn wait_for_closed(&self) {
        for _ in 0..200 {
            if self.last_prompt().status == "closed" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the phone still shows the prompt: {:?}", self.last_prompt());
    }

    /// Answers the open prompts, as a tap on the phone does.
    pub fn answer(&self, status: &str) {
        for prompt in self.prompts.lock().unwrap().iter_mut().filter(|p| p.status == "pending") {
            prompt.status = status.to_owned();
        }
    }

    /// Waits until the relay got `count` pushes.
    pub async fn wait_for_pushes(&self, count: usize) -> Vec<Value> {
        for _ in 0..200 {
            let pushes = self.pushes.lock().unwrap().clone();
            if pushes.len() >= count {
                return pushes;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the relay did not get {count} push(es)");
    }

    /// The broker's messages to the person, as the phone shows them.
    pub fn notices(&self) -> Vec<String> {
        self.pushes
            .lock()
            .unwrap()
            .iter()
            .filter(|push| push["type"] == "notice")
            .filter_map(|push| open(PUSH_SECRET, push["data"].as_str()?)["notice"].as_str().map(str::to_owned))
            .collect()
    }

    /// Waits for `count` notices.
    pub async fn wait_for_notices(&self, count: usize) -> Vec<String> {
        for _ in 0..200 {
            let notices = self.notices();
            if notices.len() >= count {
                return notices;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the phone did not get {count} notice(s)");
    }

    /// Lists the open requests and answers them, until the test ends. A new broker process on
    /// the same files keeps its iroh key, so the phone connects again after a restart.
    async fn run(self: Arc<Self>, data_dir: PathBuf, key: SecretKey) {
        let endpoint = Endpoint::builder(presets::Minimal).secret_key(key).bind().await.expect("an iroh endpoint");
        loop {
            if let Some(connection) = connect(&endpoint, &data_dir).await {
                let push = PushRegistration {
                    environment: "sandbox".into(),
                    public_key: rbw::base64::encode(public_key(PUSH_SECRET)),
                    token: Some("aa".repeat(32)),
                    start_token: None,
                };
                let _ = call(&connection, &Request::RegisterPush { push }).await;
                while self.poll(&connection).await {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// One look at the open requests. False when the connection is gone.
    async fn poll(&self, connection: &iroh::endpoint::Connection) -> bool {
        let Ok(Ok(list)) =
            tokio::time::timeout(Duration::from_secs(5), call(connection, &Request::Pending { since: 0, wait: 0 }))
                .await
        else {
            return false;
        };
        let items = list["items"].as_array().cloned().unwrap_or_default();
        let mode = *self.mode.lock().unwrap();
        let mut to_send = Vec::new();
        {
            let mut prompts = self.prompts.lock().unwrap();
            for item in &items {
                let id = item["id"].as_str().unwrap_or_default();
                if prompts.iter().any(|prompt| prompt.id == id) {
                    continue;
                }
                let status = match mode {
                    Phone::Approves => "approved",
                    Phone::Denies => "denied",
                    Phone::Waits => "pending",
                };
                prompts.push(Prompt {
                    id: id.to_owned(),
                    title: item["title"].as_str().unwrap_or_default().to_owned(),
                    prompt: item["prompt"].as_str().unwrap_or_default().to_owned(),
                    status: status.to_owned(),
                    sent: false,
                });
            }
            let open = |id: &str| items.iter().any(|item| item["id"] == id);
            for prompt in prompts.iter_mut() {
                match prompt.status.as_str() {
                    "pending" if !open(&prompt.id) => prompt.status = "closed".into(),
                    "approved" | "denied" if !prompt.sent && open(&prompt.id) => {
                        prompt.sent = true;
                        to_send.push((prompt.id.clone(), prompt.status == "approved"));
                    }
                    _ => {}
                }
            }
        }
        for (id, approve) in to_send {
            let request = if approve { Request::Approve { id } } else { Request::Deny { id } };
            let _ = call(connection, &request).await;
        }
        true
    }
}

/// Connects to the broker of `data_dir` on this machine, at the address of its newest
/// `devices_listening` line.
async fn connect(endpoint: &Endpoint, data_dir: &std::path::Path) -> Option<iroh::endpoint::Connection> {
    let log = std::fs::read_to_string(data_dir.join("broker.log")).ok()?;
    let listening: Value = log
        .lines()
        .rev()
        .filter(|line| line.contains(r#""event":"devices_listening""#))
        .find_map(|line| serde_json::from_str(line).ok())?;
    let broker: iroh::EndpointId = listening["endpoint"].as_str()?.parse().ok()?;
    let port = listening["ports"][0].as_u64()? as u16;
    let address = EndpointAddr::new(broker).with_ip_addr(([127, 0, 0, 1], port).into());
    tokio::time::timeout(Duration::from_secs(1), endpoint.connect(address, ALPN)).await.ok()?.ok()
}

async fn relay_push(State(phone): State<Arc<FakePhone>>, Json(body): Json<Value>) -> Json<Value> {
    phone.pushes.lock().unwrap().push(body);
    Json(json!({ "ok": true }))
}

/// Starts the fake relay. Returns the phone and the relay's port.
pub async fn start_relay() -> (Arc<FakePhone>, u16) {
    let phone =
        Arc::new(FakePhone { mode: Mutex::new(Phone::Approves), prompts: Mutex::default(), pushes: Mutex::default() });
    let router = Router::new().route("/v1/push", post(relay_push)).with_state(phone.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (phone, port)
}

/// Pairs the phone with a ticket, as `agent-vault device add phone` and a scan do, and starts
/// its loop.
pub async fn pair(phone: &Arc<FakePhone>, data_dir: PathBuf) {
    let key = SecretKey::from_bytes(&[7; 32]);
    let endpoint = Endpoint::builder(presets::Minimal).secret_key(key.clone()).bind().await.expect("an iroh endpoint");
    let token = "phone-ticket-token-0123456789abcdef";
    std::fs::write(data_dir.join("device-enroll"), format!("{token}\nphone\n")).unwrap();
    let connection = connect(&endpoint, &data_dir).await.expect("the phone reaches the broker");
    call(&connection, &Request::PairStart { token: token.into(), name: "phone".into(), passkey: false })
        .await
        .expect("the phone pairs");
    connection.close(0u32.into(), b"paired");
    endpoint.close().await;
    tokio::spawn(phone.clone().run(data_dir, key));
}

pub fn public_key(secret: [u8; 32]) -> [u8; 32] {
    curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(secret).to_bytes()
}

/// Opens a message that the broker sealed for the phone's key, as the app does with CryptoKit.
pub fn open(secret: [u8; 32], message: &str) -> Value {
    use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
    use curve25519_dalek::montgomery::MontgomeryPoint;
    let bytes = rbw::base64::decode(message).unwrap();
    let (ephemeral, rest) = bytes.split_at(32);
    let (nonce, sealed) = rest.split_at(12);
    let shared = MontgomeryPoint(ephemeral.try_into().unwrap()).mul_clamped(secret).to_bytes();
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&[ephemeral, &public_key(secret)[..]].concat()), &shared)
        .expand(b"agent-vault push v1", &mut key)
        .unwrap();
    serde_json::from_slice(&Aes256Gcm::new(&key.into()).decrypt(nonce.into(), sealed).unwrap()).unwrap()
}
