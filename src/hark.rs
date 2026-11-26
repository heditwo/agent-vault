//! Hark: the service that shows a prompt on the phone and returns the person's answer.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

use reqwest::Method;
use serde_json::{Value, json};

use crate::log;

const POLL_SECONDS: u64 = 25;
const RETRY_PAUSE: Duration = Duration::from_secs(2);
const WARN_BEFORE_EXPIRY: Duration = Duration::from_secs(7 * 86_400);
const DAY: Duration = Duration::from_secs(86_400);

pub struct Prompt<'a> {
    pub title: &'a str,
    pub text: &'a str,
    pub style: &'a str,
    pub wait: Duration,
}

pub enum PhoneAnswer {
    /// The status that Hark reports: `approved`, `denied`, `expired`, or another final state.
    Status(String),
    /// Hark took the prompt, but no phone received it.
    Undelivered,
}

pub struct Hark {
    http: reqwest::Client,
    api: String,
    token_file: PathBuf,
    /// Read from `token_file` at start, and again by `reload`.
    token: Mutex<Option<String>>,
}

fn read_token(file: &Path) -> Option<String> {
    std::fs::read_to_string(file).ok().map(|token| token.trim().to_owned()).filter(|token| !token.is_empty())
}

impl Hark {
    pub fn new(api: String, token_file: PathBuf) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(concat!("agent-vault/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(POLL_SECONDS + 10))
            .pool_idle_timeout(Duration::from_secs(300))
            .tcp_keepalive(Duration::from_secs(60))
            .build()
            .expect("HTTP client");
        let token = Mutex::new(read_token(&token_file));
        Hark { http, api, token_file, token }
    }

    pub fn has_token(&self) -> bool {
        self.token.lock().unwrap().is_some()
    }

    /// Reads the token file again, after `agent-vault hark-token` saved a new token. A restart
    /// would do the same, but a restart also locks the vault.
    pub fn reload(&self) -> bool {
        let token = read_token(&self.token_file);
        let loaded = token.is_some();
        *self.token.lock().unwrap() = token;
        loaded
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, String> {
        let fail = |detail: String| format!("Hark {method} {path}: {detail}");
        let token = self.token.lock().unwrap().clone().ok_or_else(|| fail("the broker has no Hark token".into()))?;
        let mut request = self.http.request(method.clone(), format!("{}{path}", self.api)).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.map_err(|e| fail(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let detail: String = response.text().await.unwrap_or_default().chars().take(300).collect();
            return Err(fail(format!("HTTP {}: {}", status.as_u16(), detail.trim())));
        }
        response.json().await.map_err(|e| fail(e.to_string()))
    }

    /// Shows the prompt and waits for the answer. `interaction` gets the prompt's ID as soon as
    /// Hark has it, so the caller can close the prompt when another device answers first.
    pub async fn ask(&self, prompt: &Prompt<'_>, interaction: &Mutex<Option<String>>) -> Result<PhoneAnswer, String> {
        if !self.has_token() {
            return Ok(PhoneAnswer::Undelivered);
        }
        let created = self
            .call(
                Method::POST,
                "/interactions",
                Some(json!({
                    "title": prompt.title,
                    "prompt": prompt.text,
                    "kind": "approval",
                    "presentation": "live_activity",
                    "style": prompt.style,
                    "primaryLabel": "Approve",
                    "secondaryLabel": "Deny",
                    "expiresInSeconds": prompt.wait.as_secs(),
                })),
            )
            .await?;
        let id = created["interaction"]["id"].as_str().ok_or("Hark returned no interaction ID")?.to_owned();
        *interaction.lock().unwrap() = Some(id.clone());

        if created["accepted"].as_u64().unwrap_or(0) == 0 {
            self.cancel(&id).await;
            return Ok(PhoneAnswer::Undelivered);
        }

        let deadline = Instant::now() + prompt.wait + Duration::from_secs(10);
        let wait_path = format!("/interactions/{id}/wait?timeout={POLL_SECONDS}");
        let mut failure = None;
        while Instant::now() < deadline {
            match self.call(Method::GET, &wait_path, None).await {
                Ok(result) => match result["interaction"]["status"].as_str() {
                    Some("pending") | None => {}
                    Some(status) => return Ok(PhoneAnswer::Status(status.to_owned())),
                },
                // The prompt is still on the phone. One failed poll must not lose its answer.
                Err(message) => {
                    failure = Some(message);
                    tokio::time::sleep(RETRY_PAUSE).await;
                }
            }
        }
        match failure {
            Some(message) => Err(message),
            None => Ok(PhoneAnswer::Status("expired".into())),
        }
    }

    pub async fn cancel(&self, interaction: &str) {
        let _ = self.call(Method::POST, &format!("/interactions/{interaction}/cancel"), Some(json!({}))).await;
    }

    /// Sends a notification. A failure goes to the log: no caller can do more than that.
    pub async fn notify(&self, body: &str) {
        if !self.has_token() {
            return;
        }
        let sent =
            self.call(Method::POST, "/notifications", Some(json!({ "title": "agent-vault", "body": body }))).await;
        if let Err(message) = sent {
            log::event(json!({ "event": "hark_error", "error": message }));
        }
    }

    /// Checks the token each day and tells the person before it expires. Hark does not let a
    /// program renew its own token.
    pub async fn watch_token(&self) {
        if !self.has_token() {
            return;
        }
        let mut tick = tokio::time::interval(DAY);
        loop {
            tick.tick().await;
            let status = match self.call(Method::GET, "/auth/status", None).await {
                Ok(status) => status,
                Err(message) => {
                    log::event(
                        json!({ "event": "hark_token_error", "error": message, "hint": "Run 'agent-vault hark-token'." }),
                    );
                    continue;
                }
            };
            let Some(expires) =
                status["token"]["expiresAt"].as_str().and_then(|at| humantime::parse_rfc3339_weak(at).ok())
            else {
                continue;
            };
            let left = expires.duration_since(SystemTime::now()).unwrap_or_default();
            if left > WARN_BEFORE_EXPIRY {
                continue;
            }
            let days = left.as_secs() / DAY.as_secs();
            log::event(json!({ "event": "hark_token_expiring", "days_left": days }));
            self.notify(&format!(
                "The agent-vault Hark token expires in {days} days. After that, agents cannot get passwords. Run 'agent-vault hark-token' to renew it."
            ))
            .await;
        }
    }
}
