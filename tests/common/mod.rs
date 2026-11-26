//! Starts the real broker binary against a fake Hark server and a fake `rbw`, so tests see what
//! a person would see on the phone and what an agent gets back.

#![allow(dead_code)]

use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path as UrlPath, State},
    routing::{get, post},
};
use serde_json::{Value, json};

pub const GITHUB_ID: &str = "11111111-1111-4111-8111-111111111111";
pub const BANK_ID: &str = "22222222-2222-4222-8222-222222222222";
pub const MAIL_ID: &str = "66666666-6666-4666-8666-666666666666";

pub fn sample_vault() -> Value {
    json!([
        { "id": GITHUB_ID, "name": "GitHub", "type": "Login", "notes": null,
          "data": { "username": "hedi", "password": "github-password", "totp": null,
                    "uris": [{ "uri": "https://github.com", "match_type": null }] } },
        { "id": MAIL_ID, "name": "Mail", "type": "Login", "notes": null,
          "data": { "username": "hedi", "password": "mail-password", "totp": "otpauth://totp/x",
                    "uris": [{ "uri": "https://mail.example", "match_type": null }] } },
        { "id": BANK_ID, "name": "Bank", "type": "Login", "notes": null,
          "data": { "username": "hedi@example.com", "password": "bank-password", "totp": null,
                    "uris": [{ "uri": "https://mybank.com", "match_type": null }] } },
        { "id": "33333333-3333-4333-8333-333333333333", "name": "Visa", "type": "Card", "notes": null,
          "data": { "cardholder_name": "Hedi", "brand": "Visa", "number": "4111 1111 1111 4242",
                    "exp_month": "12", "exp_year": "2030", "code": "123" } },
        { "id": "44444444-4444-4444-8444-444444444444", "name": "Me", "type": "Identity", "notes": null,
          "data": { "title": "Mr", "first_name": "Hedi", "middle_name": null, "last_name": "Test",
                    "email": "hedi@example.com", "phone": "555", "address1": "1 Main St", "address2": null,
                    "address3": null, "city": "Town", "state": "CA", "postal_code": "90000", "country": "US",
                    "username": "hedi", "ssn": "000-00-0000", "passport_number": "P123", "license_number": "L123" } }
    ])
}

/// What the person does with a phone prompt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phone {
    Approves,
    Denies,
    /// The prompt stays open until the test answers it.
    Waits,
    /// Hark accepts the prompt but no phone receives it.
    Unreachable,
}

#[derive(Clone, Debug)]
pub struct Prompt {
    pub id: String,
    pub title: String,
    pub prompt: String,
    pub status: String,
}

pub struct FakeHark {
    phone: Mutex<Phone>,
    /// How many of the next polls for an answer fail, as they do when the network drops.
    pub failing_polls: AtomicUsize,
    pub prompts: Mutex<Vec<Prompt>>,
    pub notifications: Mutex<Vec<String>>,
}

impl FakeHark {
    pub fn set_phone(&self, phone: Phone) {
        *self.phone.lock().unwrap() = phone;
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

    /// Answers the open prompts, as a tap on the phone does.
    pub fn answer(&self, status: &str) {
        for prompt in self.prompts.lock().unwrap().iter_mut().filter(|p| p.status == "pending") {
            prompt.status = status.to_owned();
        }
    }
}

async fn create_interaction(State(hark): State<Arc<FakeHark>>, Json(body): Json<Value>) -> Json<Value> {
    let phone = *hark.phone.lock().unwrap();
    let mut prompts = hark.prompts.lock().unwrap();
    let id = format!("int_{}", prompts.len() + 1);
    prompts.push(Prompt {
        id: id.clone(),
        title: body["title"].as_str().unwrap_or_default().to_owned(),
        prompt: body["prompt"].as_str().unwrap_or_default().to_owned(),
        status: match phone {
            Phone::Approves => "approved",
            Phone::Denies => "denied",
            Phone::Waits | Phone::Unreachable => "pending",
        }
        .to_owned(),
    });
    Json(json!({ "interaction": { "id": id }, "accepted": u8::from(phone != Phone::Unreachable) }))
}

async fn wait_interaction(
    State(hark): State<Arc<FakeHark>>,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    let fails = hark.failing_polls.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(1));
    if fails.is_ok() {
        return Err(axum::http::StatusCode::BAD_GATEWAY);
    }
    Ok(wait_for_answer(&hark, id).await)
}

async fn wait_for_answer(hark: &FakeHark, id: String) -> Json<Value> {
    for _ in 0..10 {
        let status = hark.prompts.lock().unwrap().iter().find(|p| p.id == id).map(|p| p.status.clone());
        match status.as_deref() {
            Some("pending") => tokio::time::sleep(Duration::from_millis(20)).await,
            Some(status) => return Json(json!({ "interaction": { "id": id, "status": status } })),
            None => break,
        }
    }
    Json(json!({ "interaction": { "id": id, "status": "pending" } }))
}

async fn cancel_interaction(State(hark): State<Arc<FakeHark>>, UrlPath(id): UrlPath<String>) -> Json<Value> {
    for prompt in hark.prompts.lock().unwrap().iter_mut().filter(|p| p.id == id && p.status == "pending") {
        prompt.status = "cancelled".to_owned();
    }
    Json(json!({}))
}

async fn notify(State(hark): State<Arc<FakeHark>>, Json(body): Json<Value>) -> Json<Value> {
    hark.notifications.lock().unwrap().push(body["body"].as_str().unwrap_or_default().to_owned());
    Json(json!({}))
}

async fn start_hark() -> (Arc<FakeHark>, u16) {
    let hark = Arc::new(FakeHark {
        phone: Mutex::new(Phone::Approves),
        failing_polls: AtomicUsize::new(0),
        prompts: Mutex::default(),
        notifications: Mutex::default(),
    });
    let router = Router::new()
        .route("/interactions", post(create_interaction))
        .route("/interactions/{id}/wait", get(wait_interaction))
        .route("/interactions/{id}/cancel", post(cancel_interaction))
        .route("/notifications", post(notify))
        .route("/auth/status", get(|| async { Json(json!({ "token": {} })) }))
        .with_state(hark.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (hark, port)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub struct Broker {
    child: Child,
    pub port: u16,
    pub dir: PathBuf,
    pub hark: Arc<FakeHark>,
    hark_port: u16,
    env: Vec<(String, String)>,
    http: reqwest::Client,
}

fn spawn(dir: &Path, port: u16, hark_port: u16, env: &[(String, String)]) -> Child {
    let log = |name: &str| std::fs::OpenOptions::new().create(true).append(true).open(dir.join(name)).unwrap();
    Command::new(env!("CARGO_BIN_EXE_agent-vaultd"))
        .env("AGENT_VAULT_PORT", port.to_string())
        .env("AGENT_VAULT_RBW", Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-rbw"))
        .env("FAKE_RBW_DIR", dir.join("rbw"))
        .env("AGENT_VAULT_HARK_API", format!("http://127.0.0.1:{hark_port}"))
        .env("AGENT_VAULT_HARK_TOKEN_FILE", dir.join("hark-token"))
        .env("AGENT_VAULT_STATE_DIR", dir.join("pending"))
        .env("AGENT_VAULT_DATA_DIR", dir)
        .env("AGENT_VAULT_DEPLOY_SOCKET", dir.join("deploy.sock"))
        .env("AGENT_VAULT_PROMPT_SECONDS", "2")
        .env("AGENT_VAULT_WAIT_SECONDS", "5")
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdout(Stdio::from(log("broker.log")))
        .stderr(Stdio::from(log("broker.err")))
        .spawn()
        .expect("the broker starts")
}

/// True when this broker process answers on the port. False when the process ended, which
/// also covers an answer that came from another broker on the same port.
async fn is_ready(child: &mut Child, port: u16) -> bool {
    let http = reqwest::Client::new();
    let ended = |child: &mut Child| child.try_wait().ok().flatten().is_some();
    for _ in 0..200 {
        if ended(child) {
            return false;
        }
        if http.get(format!("http://127.0.0.1:{port}/health")).send().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
            return !ended(child);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

impl Broker {
    pub async fn start() -> Self {
        Self::start_with(&[]).await
    }

    pub async fn start_with(env: &[(&str, &str)]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "broker-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("rbw")).unwrap();
        std::fs::write(dir.join("rbw/vault.json"), sample_vault().to_string()).unwrap();
        std::fs::write(dir.join("hark-token"), "hark_test\n").unwrap();

        let (hark, hark_port) = start_hark().await;
        let env: Vec<(String, String)> =
            env.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
        // Another test can take the free port before this broker listens on it. A broker that
        // cannot listen exits, and this tries the next port.
        for _ in 0..10 {
            let port = free_port();
            let mut child = spawn(&dir, port, hark_port, &env);
            if is_ready(&mut child, port).await {
                return Broker { child, port, dir, hark, hark_port, env, http: reqwest::Client::new() };
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("the broker did not start: {}", std::fs::read_to_string(dir.join("broker.err")).unwrap_or_default());
    }

    /// Stops the broker with SIGTERM, as systemd does, and starts it again on the same files.
    pub async fn restart(&mut self) {
        let _ = Command::new("kill").arg(self.child.id().to_string()).status();
        let _ = self.child.wait();
        self.child = spawn(&self.dir, self.port, self.hark_port, &self.env);
        assert!(
            is_ready(&mut self.child, self.port).await,
            "the broker did not start again: {}",
            self.read("broker.err")
        );
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    /// Sends a request as an agent does and returns the status code and the JSON body.
    pub async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let response = self.http.post(self.url(path)).json(&body).send().await.expect("the broker answers");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    pub fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.dir.join(file)).unwrap_or_default()
    }

    /// The `rbw` command lines the broker ran, one per line, shell-quoted.
    pub fn rbw_calls(&self) -> Vec<String> {
        self.read("rbw/calls.log").lines().map(|line| line.trim().to_owned()).collect()
    }

    pub fn vault(&self) -> Value {
        serde_json::from_str(&self.read("rbw/vault.json")).unwrap()
    }

    pub fn set_vault(&self, vault: &Value) {
        std::fs::write(self.dir.join("rbw/vault.json"), vault.to_string()).unwrap();
    }

    pub fn vault_item(&self, id: &str) -> Value {
        self.vault().as_array().unwrap().iter().find(|item| item["id"] == id).cloned().expect("the item exists")
    }

    /// Makes `rbw unlocked` fail, as it does before `agent-vault unlock`.
    pub fn lock_vault(&self) {
        std::fs::write(self.dir.join("rbw/locked"), "").unwrap();
    }

    /// The saved password changes and new logins, as `agent-vault pending` reads them.
    pub fn pending(&self) -> Vec<Value> {
        let Ok(entries) = std::fs::read_dir(self.dir.join("pending")) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| serde_json::from_str(&std::fs::read_to_string(entry.path()).ok()?).ok())
            .collect()
    }

    /// The finished requests, oldest first, as `agent-vault history` reads them.
    pub fn history(&self) -> Vec<Value> {
        self.read("history.jsonl").lines().filter_map(|line| serde_json::from_str(line).ok()).collect()
    }

    /// Sends a request with extra headers, as a web page or a rebound DNS name does.
    pub async fn post_with_headers(&self, path: &str, headers: &[(&str, &str)], body: Value) -> u16 {
        let mut request = self.http.post(self.url(path)).json(&body);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.expect("the broker answers").status().as_u16()
    }

    /// Asks for a deploy approval on the root-only socket, as `agent-vault-deploy` does.
    pub async fn approve_deploy(&self, body: Value) -> Value {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut socket =
            tokio::net::UnixStream::connect(self.dir.join("deploy.sock")).await.expect("the deploy socket");
        let body = body.to_string();
        let request = format!(
            "POST /approve HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        socket.read_to_string(&mut answer).await.unwrap();
        let json = answer.split("\r\n\r\n").nth(1).unwrap_or_default();
        serde_json::from_str(json.trim()).unwrap_or(Value::Null)
    }

    pub async fn mcp(&self) -> Mcp<'_> {
        Mcp::connect(self).await
    }

    /// Puts a desktop build where `agent-vault-deploy` puts it after an approval.
    pub fn serve_build(&self, commit: &str, bytes: &[u8]) {
        std::fs::create_dir_all(self.dir.join("desktop")).unwrap();
        std::fs::write(self.dir.join("desktop/agent-vault.exe"), bytes).unwrap();
        let info = json!({ "commit": commit, "sha256": "unused", "size": bytes.len() });
        std::fs::write(self.dir.join("desktop/version.json"), info.to_string()).unwrap();
    }

    /// Writes a pairing ticket, as `agent-vault device add` does, and returns its token.
    pub fn add_ticket(&self, name: &str) -> String {
        let token = "test-ticket-token-0123456789abcdef".to_owned();
        std::fs::write(self.dir.join("device-enroll"), format!("{token}\n{name}\n")).unwrap();
        token
    }

    /// A desktop app with a new key of its own, connected to the broker over iroh on this
    /// machine (no relay and no address lookup).
    pub async fn desktop(&self) -> Desktop {
        use agent_vault_protocol::ALPN;
        use iroh::{Endpoint, EndpointAddr, endpoint::presets};

        let broker_id: iroh::EndpointId = self.read("endpoint-id").trim().parse().expect("the broker's endpoint ID");
        let port = self
            .read("broker.log")
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|line| line["event"] == "devices_listening")
            .and_then(|line| line["ports"][0].as_u64())
            .expect("the broker logs its iroh port");
        let endpoint = Endpoint::builder(presets::Minimal).bind().await.expect("an iroh endpoint");
        let address = EndpointAddr::new(broker_id).with_ip_addr(([127, 0, 0, 1], port as u16).into());
        let connection = tokio::time::timeout(Duration::from_secs(10), endpoint.connect(address, ALPN))
            .await
            .expect("the broker answers in time")
            .expect("the broker accepts the connection");
        Desktop { _endpoint: endpoint, connection }
    }
}

pub struct Desktop {
    _endpoint: iroh::Endpoint,
    connection: iroh::endpoint::Connection,
}

impl Desktop {
    /// Sends one request as the desktop app does. `Err` is the broker's refusal.
    pub async fn call(&self, request: agent_vault_protocol::Request) -> Result<Value, String> {
        tokio::time::timeout(Duration::from_secs(10), agent_vault_protocol::call(&self.connection, &request))
            .await
            .expect("the broker answers in time")
    }

    pub async fn pair(&self, token: &str) -> Result<Value, String> {
        self.call(agent_vault_protocol::Request::PairStart {
            token: token.to_owned(),
            name: "TEST-PC".into(),
            passkey: false,
        })
        .await
    }

    /// Downloads the desktop build that the broker serves, as the app's updater does.
    pub async fn download_build(&self) -> Result<Vec<u8>, String> {
        agent_vault_protocol::fetch(&self.connection, &agent_vault_protocol::Request::UpdateDownload).await
    }

    /// The open requests that this device sees.
    pub async fn open_requests(&self) -> Result<Vec<agent_vault_protocol::Item>, String> {
        let answer = self.call(agent_vault_protocol::Request::Pending { since: 0, wait: 0 }).await?;
        Ok(serde_json::from_value(answer["items"].clone()).unwrap())
    }

    /// The state of the vault that the broker shows to this device: the `vault` field of the
    /// `Pending` answer.
    pub async fn vault_state(&self) -> Result<Value, String> {
        let answer = self.call(agent_vault_protocol::Request::Pending { since: 0, wait: 0 }).await?;
        Ok(answer["vault"].clone())
    }

    /// Sends the master password, as the app's unlock card does.
    pub async fn unlock_vault(&self, password: &str) -> Result<Value, String> {
        let password = agent_vault_protocol::Password::new(password.to_owned());
        self.call(agent_vault_protocol::Request::VaultUnlock { password }).await
    }

    /// Waits until the broker shows one open request, and returns it.
    pub async fn next_request(&self) -> agent_vault_protocol::Item {
        for _ in 0..100 {
            if let Some(item) = self.open_requests().await.expect("a paired device").into_iter().next() {
                return item;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("no request reached the desktop");
    }
}

/// A minimal MCP client over Streamable HTTP: enough to call the broker's tools.
pub struct Mcp<'a> {
    broker: &'a Broker,
    session: String,
    next_id: u64,
}

impl<'a> Mcp<'a> {
    async fn connect(broker: &'a Broker) -> Self {
        let response = broker
            .http
            .post(broker.url("/mcp"))
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "0" } } }))
            .send()
            .await
            .expect("the MCP server answers");
        let session = response.headers()["mcp-session-id"].to_str().unwrap().to_owned();
        let instructions = last_event(&response.text().await.unwrap())["result"]["instructions"].clone();
        assert!(instructions.as_str().is_some_and(|text| text.contains("execute")), "the server sends its rules");
        let mcp = Mcp { broker, session, next_id: 1 };
        mcp.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await;
        mcp
    }

    async fn send(&self, message: Value) -> String {
        self.broker
            .http
            .post(self.broker.url("/mcp"))
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Session-Id", &self.session)
            .json(&message)
            .send()
            .await
            .expect("the MCP server answers")
            .text()
            .await
            .unwrap()
    }

    /// Calls a tool as the OpenCode session `session` and returns its structured result.
    pub async fn call(&mut self, tool: &str, arguments: Value, session: Option<&str>) -> Value {
        self.next_id += 1;
        let mut params = json!({ "name": tool, "arguments": arguments });
        if let Some(session) = session {
            params["_meta"] = json!({ "ai.opencode/sessionID": session });
        }
        let body =
            self.send(json!({ "jsonrpc": "2.0", "id": self.next_id, "method": "tools/call", "params": params })).await;
        let answer = last_event(&body);
        assert_eq!(answer["result"]["isError"], false, "{answer}");
        answer["result"]["structuredContent"].clone()
    }

    pub async fn tools(&mut self) -> Vec<String> {
        self.next_id += 1;
        let body = self.send(json!({ "jsonrpc": "2.0", "id": self.next_id, "method": "tools/list" })).await;
        let mut names: Vec<String> = last_event(&body)["result"]["tools"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
            .collect();
        names.sort();
        names
    }
}

fn last_event(body: &str) -> Value {
    body.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|data| serde_json::from_str(data).ok())
        .next_back()
        .unwrap_or(Value::Null)
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}
