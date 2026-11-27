//! Starts the real broker binary against a fake Hark server, a fake GitHub API and a real
//! Vaultwarden server, so tests see what a person would see on the phone and what an agent gets
//! back.

#![allow(dead_code)]

pub mod cloud;
pub mod github;
pub mod vaultwarden;

use std::{
    collections::HashMap,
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
pub use vaultwarden::{Account, Kdf, Server};

/// The one-time code secret of the "Mail" login.
pub const MAIL_TOTP: &str = "otpauth://totp/Mail:hedi?secret=JBSWY3DPEHPK3PXP&issuer=Mail";

/// The codes for `MAIL_TOTP` around now, so that a test does not fail at the end of a period.
pub fn mail_codes() -> Vec<String> {
    let totp = totp_rs::TOTP::new_unchecked(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        totp_rs::Secret::Encoded("JBSWY3DPEHPK3PXP".into()).to_bytes().unwrap(),
    );
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    [now - 30, now, now + 30].iter().map(|time| totp.generate(*time)).collect()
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
    /// The broker's data directory. Its log files are here too.
    pub dir: PathBuf,
    /// The test directory: the home and XDG directories are in it.
    pub root: PathBuf,
    pub control_socket: PathBuf,
    pub hark_token_file: PathBuf,
    pub github_token_file: PathBuf,
    pub hark: Arc<FakeHark>,
    pub github: Arc<github::FakeGitHub>,
    /// The person's Bitwarden account, with the sample items.
    pub account: Account,
    hark_port: u16,
    env: Vec<(String, String)>,
    http: reqwest::Client,
}

/// How a test starts the broker.
#[derive(Clone, Copy)]
pub struct Options<'a> {
    pub env: &'a [(&'a str, &'a str)],
    pub kdf: Kdf,
    /// Without the `AGENT_VAULT_*` paths: the broker finds its files from `HOME` and the XDG
    /// variables, which are in the test directory.
    pub default_paths: bool,
    pub hark_token: bool,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Options { env: &[], kdf: Kdf::Pbkdf2, default_paths: false, hark_token: true }
    }
}

/// The whole environment of the broker and its subcommands. Nothing comes from the
/// environment of the test, so no setting can point to the person's own files.
fn environment(root: &Path, default_paths: bool) -> Vec<(String, String)> {
    let home = root.join("home");
    let mut env: Vec<(&str, PathBuf)> = vec![
        ("PATH", std::env::var_os("PATH").unwrap_or_default().into()),
        ("HOME", home.clone()),
        ("XDG_CONFIG_HOME", home.join(".config")),
        ("XDG_CACHE_HOME", home.join(".cache")),
        ("XDG_DATA_HOME", home.join(".local/share")),
        ("XDG_STATE_HOME", home.join(".local/state")),
        ("XDG_RUNTIME_DIR", root.join("run")),
    ];
    if !default_paths {
        env.extend([
            ("AGENT_VAULT_DATA_DIR", root.to_owned()),
            ("AGENT_VAULT_STATE_DIR", root.join("pending")),
            ("AGENT_VAULT_HARK_TOKEN_FILE", root.join("hark-token")),
            ("AGENT_VAULT_GITHUB_TOKEN_FILE", root.join("github-token")),
            ("AGENT_VAULT_CONTROL_SOCKET", root.join("control.sock")),
        ]);
    }
    env.into_iter().map(|(name, value)| (name.to_owned(), value.to_string_lossy().into_owned())).collect()
}

fn spawn(dir: &Path, port: u16, hark_port: u16, env: &[(String, String)]) -> Child {
    let log = |name: &str| std::fs::OpenOptions::new().create(true).append(true).open(dir.join(name)).unwrap();
    Command::new(env!("CARGO_BIN_EXE_agent-vaultd"))
        .env_clear()
        .env("AGENT_VAULT_HARK_API", format!("http://127.0.0.1:{hark_port}"))
        .env("AGENT_VAULT_PROMPT_SECONDS", "2")
        .env("AGENT_VAULT_WAIT_SECONDS", "5")
        .envs(env.iter().map(|(name, value)| (name, value)))
        .env("AGENT_VAULT_PORT", port.to_string())
        .stdout(Stdio::from(log("broker.log")))
        .stderr(Stdio::from(log("broker.err")))
        .spawn()
        .expect("the broker starts")
}

/// How many times the broker in `dir` wrote that it listens.
fn times_listening(dir: &Path) -> usize {
    let log = std::fs::read_to_string(dir.join("broker.log")).unwrap_or_default();
    log.lines().filter(|line| line.contains(r#""event":"listening""#)).count()
}

/// True when this broker process listens: its own log says so once more than `before`. An
/// answer on the port proves nothing, because the broker of another test can have the port.
async fn is_ready(child: &mut Child, dir: &Path, before: usize) -> bool {
    for _ in 0..400 {
        if child.try_wait().ok().flatten().is_some() {
            return false;
        }
        if times_listening(dir) > before {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

/// What a subcommand of `agent-vaultd` did.
pub struct Run {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Broker {
    /// A broker that is logged in to the shared server and unlocked.
    pub async fn start() -> Self {
        Self::start_with(&[]).await
    }

    pub async fn start_with(env: &[(&str, &str)]) -> Self {
        Self::start_with_options(Options { env, ..Options::default() }).await
    }

    pub async fn start_with_options(options: Options<'_>) -> Self {
        let broker = Self::launch(&Server::shared().url, options).await;
        broker.login().await;
        broker
    }

    /// A broker that is logged in to `server` and unlocked.
    pub async fn start_on(server: &Server) -> Self {
        let broker = Self::launch(&server.url, Options::default()).await;
        broker.login().await;
        broker
    }

    pub async fn start_locked() -> Self {
        let broker = Self::start().await;
        broker.lock().await;
        broker
    }

    /// A broker without an account. The person's account exists on the server.
    pub async fn start_logged_out() -> Self {
        Self::launch(&Server::shared().url, Options::default()).await
    }

    pub async fn launch(server: &str, options: Options<'_>) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // A short name: a socket path in it must stay under 108 bytes (SUN_LEN), also when the
        // checkout is deep.
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "b{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("run")).unwrap();
        let mut env = environment(&root, options.default_paths);
        env.extend(options.env.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())));
        let paths = run_paths(&env).await;
        let path = |name: &str| PathBuf::from(&paths[name]);
        let (dir, control_socket, hark_token_file, github_token_file) =
            (path("data_dir"), path("control_socket"), path("hark_token_file"), path("github_token_file"));
        for path in [&dir, &control_socket, &hark_token_file, &github_token_file] {
            assert!(path.starts_with(&root), "{} is outside the test directory", path.display());
        }
        std::fs::create_dir_all(&dir).unwrap();
        if options.hark_token {
            std::fs::create_dir_all(hark_token_file.parent().unwrap()).unwrap();
            std::fs::write(&hark_token_file, "hark_test\n").unwrap();
        }
        let account = Account::register_with(server, options.kdf).await;
        account.seed().await;

        let (hark, hark_port) = start_hark().await;
        let github = github::start().await;
        env.push(("AGENT_VAULT_GITHUB_API".into(), github.api.clone()));
        // Another test can take the free port before this broker listens on it. A broker that
        // cannot listen exits, and this tries the next port.
        for _ in 0..10 {
            let port = free_port();
            let before = times_listening(&dir);
            let mut child = spawn(&dir, port, hark_port, &env);
            if is_ready(&mut child, &dir, before).await {
                env.push(("AGENT_VAULT_PORT".into(), port.to_string()));
                return Broker {
                    child,
                    port,
                    dir,
                    root,
                    control_socket,
                    hark_token_file,
                    github_token_file,
                    hark,
                    github,
                    account,
                    hark_port,
                    env,
                    http: reqwest::Client::new(),
                };
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("the broker did not start: {}", std::fs::read_to_string(dir.join("broker.err")).unwrap_or_default());
    }

    /// Stops the broker with SIGTERM, as systemd does, and starts it again on the same files.
    pub async fn restart(&mut self) {
        self.restart_after(|| {}).await;
    }

    /// Stops the broker with SIGTERM, runs `while_stopped`, and starts the broker again on the
    /// same files. For files that an earlier version of the broker left.
    pub async fn restart_after(&mut self, while_stopped: impl FnOnce()) {
        let _ = Command::new("kill").arg(self.child.id().to_string()).status();
        let _ = self.child.wait();
        while_stopped();
        let before = times_listening(&self.dir);
        self.child = spawn(&self.dir, self.port, self.hark_port, &self.env);
        assert!(
            is_ready(&mut self.child, &self.dir, before).await,
            "the broker did not start again: {}",
            self.read("broker.err")
        );
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Runs `agent-vaultd` with `args`, as the person does in a terminal, with `stdin` as input.
    pub async fn run(&self, args: &[&str], stdin: &str) -> Run {
        self.run_with(&[], args, stdin).await
    }

    /// `run` with more settings in the environment. A command that does not end in 20 seconds
    /// is stopped, and counts as failed.
    pub async fn run_with(&self, env: &[(&str, &str)], args: &[&str], stdin: &str) -> Run {
        use tokio::io::AsyncWriteExt as _;
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_agent-vaultd"))
            .env_clear()
            .envs(self.env.iter().map(|(name, value)| (name.as_str(), value.as_str())))
            .envs(env.iter().copied())
            .kill_on_drop(true)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).await.unwrap();
        let Ok(output) = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await else {
            return Run { success: false, stdout: String::new(), stderr: "The command did not end.".into() };
        };
        let output = output.unwrap();
        Run {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// `agent-vaultd login` with the account's server, email address and master password.
    pub async fn login(&self) {
        let account = &self.account;
        let run = self
            .run(
                &["login", &account.server, "--email", &account.email, "--password-stdin"],
                &format!("{}\n", account.password),
            )
            .await;
        assert!(run.success, "the login works: {} {}", run.stderr, self.read("broker.log"));
    }

    /// `agent-vaultd unlock` with this master password.
    pub async fn unlock_with(&self, password: &str) -> Run {
        self.run(&["unlock", "--password-stdin"], &format!("{password}\n")).await
    }

    pub async fn unlock(&self) {
        let run = self.unlock_with(&self.account.password.clone()).await;
        assert!(run.success, "the vault unlocks: {}", run.stderr);
    }

    pub async fn lock(&self) {
        let run = self.run(&["lock"], "").await;
        assert!(run.success, "the vault locks: {}", run.stderr);
    }

    /// Makes the broker get the items from the server now, as `agent-vaultd sync` does.
    pub async fn sync(&self) {
        let run = self.run(&["sync"], "").await;
        assert!(run.success, "the sync works: {}", run.stderr);
    }

    /// `agent-vault pending show` with the account's master password.
    pub async fn pending_show(&self, id: &str) -> Run {
        self.run(&["pending", "show", id, "--password-stdin"], &format!("{}\n", self.account.password)).await
    }

    /// The lines of the broker's log with this event.
    pub fn events(&self, event: &str) -> Vec<Value> {
        self.read("broker.log")
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|line| line["event"] == event)
            .collect()
    }

    /// Waits until the broker's log has this event.
    pub async fn wait_for_event(&self, event: &str) -> Value {
        for _ in 0..200 {
            if let Some(line) = self.events(event).pop() {
                return line;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the broker did not log {event}: {}", self.read("broker.log"));
    }

    /// Waits until the broker's log has `count` lines with this event, also over restarts.
    pub async fn wait_for_events(&self, event: &str, count: usize) -> Vec<Value> {
        for _ in 0..200 {
            let lines = self.events(event);
            if lines.len() >= count {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the broker did not log {event} {count} times: {}", self.read("broker.log"));
    }

    /// A request on the control socket, as the subcommands send it.
    pub async fn control(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut socket = tokio::net::UnixStream::connect(&self.control_socket).await.expect("the control socket");
        let body = body.map(|body| body.to_string()).unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        socket.read_to_string(&mut answer).await.unwrap();
        let status = answer.split(' ').nth(1).and_then(|code| code.parse().ok()).unwrap_or(0);
        let json = answer.split("\r\n\r\n").nth(1).unwrap_or_default();
        (status, serde_json::from_str(json.trim()).unwrap_or(Value::Null))
    }

    pub async fn health(&self) -> Value {
        self.http.get(self.url("/health")).send().await.unwrap().json().await.unwrap()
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

    /// An item as it is on the server now, decrypted.
    pub async fn item(&self, name: &str) -> Value {
        self.account.item(name).await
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

    pub async fn mcp(&self) -> Mcp<'_> {
        Mcp::connect(self).await
    }

    /// Puts a desktop build where the broker serves it from.
    pub fn serve_build(&self, commit: &str, bytes: &[u8]) {
        std::fs::create_dir_all(self.dir.join("desktop")).unwrap();
        std::fs::write(self.dir.join("desktop/agent-vault.exe"), bytes).unwrap();
        let info = json!({ "commit": commit, "sha256": "unused", "size": bytes.len() });
        std::fs::write(self.dir.join("desktop/version.json"), info.to_string()).unwrap();
    }

    /// Saves the GitHub token with `agent-vault github-token --stdin`.
    pub async fn save_github_token(&self, token: &str) -> Run {
        self.run(&["github-token", "--stdin"], &format!("{token}\n")).await
    }

    /// Writes a pairing ticket, as `agent-vault device add` does, and returns its token.
    pub fn add_ticket(&self, name: &str) -> String {
        let token = "test-ticket-token-0123456789abcdef".to_owned();
        std::fs::write(self.dir.join("device-enroll"), format!("{token}\n{name}\n")).unwrap();
        token
    }

    /// The `devices_listening` line of the current run: the broker's iroh key and ports.
    pub fn endpoint(&self) -> Value {
        self.events("devices_listening").pop().expect("the broker logs its iroh endpoint")
    }

    /// A desktop app with a new key of its own, connected to the broker over iroh on this
    /// machine (no relay and no address lookup).
    pub async fn desktop(&self) -> Desktop {
        use agent_vault_protocol::ALPN;
        use iroh::{Endpoint, EndpointAddr, endpoint::presets};

        let listening = self.endpoint();
        let broker_id: iroh::EndpointId =
            listening["endpoint"].as_str().and_then(|id| id.parse().ok()).expect("the broker's endpoint ID");
        let port = listening["ports"][0].as_u64().expect("the broker logs its iroh port");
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

/// The desktop app without its window: the same connection code that the app runs, with its
/// files in a directory of the test. `snapshot` is what the window would show.
pub struct App {
    pub dir: PathBuf,
    commands: tokio::sync::mpsc::UnboundedSender<agent_vault_client::Command>,
    shown: std::sync::Arc<Mutex<agent_vault_client::Snapshot>>,
    /// The builds that the app got to install.
    pub installed: std::sync::Arc<Mutex<Vec<Vec<u8>>>>,
}

impl App {
    pub fn send(&self, command: agent_vault_client::Command) {
        self.commands.send(command).expect("the app runs");
    }

    pub fn snapshot(&self) -> agent_vault_client::Snapshot {
        self.shown.lock().unwrap().clone()
    }

    /// Waits until the app shows what `wanted` describes, for at most `seconds`.
    pub async fn wait_for_within(
        &self,
        seconds: u64,
        what: &str,
        wanted: impl Fn(&agent_vault_client::Snapshot) -> bool,
    ) -> agent_vault_client::Snapshot {
        let deadline = std::time::Instant::now() + Duration::from_secs(seconds);
        loop {
            let snapshot = self.snapshot();
            if wanted(&snapshot) {
                return snapshot;
            }
            assert!(std::time::Instant::now() < deadline, "the app never showed {what}. It shows: {snapshot:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn wait_for(
        &self,
        what: &str,
        wanted: impl Fn(&agent_vault_client::Snapshot) -> bool,
    ) -> agent_vault_client::Snapshot {
        self.wait_for_within(15, what, wanted).await
    }

    pub fn has_saved_broker(&self) -> bool {
        self.dir.join("config.json").exists()
    }
}

impl Broker {
    /// A ticket as `agent-vault device add` prints it, for the app's pairing field.
    pub fn ticket_text(&self, name: &str) -> String {
        let token = self.add_ticket(name);
        format!("av1.{}.{token}", self.endpoint()["endpoint"].as_str().unwrap())
    }

    fn iroh_address(&self) -> std::net::SocketAddr {
        let port = self.endpoint()["ports"][0].as_u64().expect("the broker logs its iroh port");
        ([127, 0, 0, 1], port as u16).into()
    }

    /// Starts the app with new files of its own: it is not paired.
    pub fn app(&self, build: &str) -> App {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = self.root.join(format!("app{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        start_app(dir, build, self.iroh_address())
    }
}

/// Starts the app on the files in `dir`. `broker` is where it looks for its broker.
pub fn start_app(dir: PathBuf, build: &str, broker: std::net::SocketAddr) -> App {
    let shown = std::sync::Arc::new(Mutex::new(agent_vault_client::Snapshot::default()));
    let installed = std::sync::Arc::new(Mutex::new(Vec::new()));
    let (publish_to, install_to) = (shown.clone(), installed.clone());
    let commands = agent_vault_client::start(agent_vault_client::Options {
        dir: dir.clone(),
        build: build.to_owned(),
        device_name: "TEST-PC".into(),
        auto_update: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        install: Box::new(move |bytes| {
            install_to.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }),
        publish: Box::new(move |snapshot| *publish_to.lock().unwrap() = snapshot),
        local_broker: Some(broker),
    });
    App { dir, commands, shown, installed }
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

/// The paths that `agent-vaultd paths` gives for this environment.
async fn run_paths(env: &[(String, String)]) -> HashMap<String, String> {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_agent-vaultd"))
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .arg("paths")
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let paths: HashMap<String, String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    paths
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}
