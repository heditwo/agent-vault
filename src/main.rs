use std::{
    collections::HashMap,
    env,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::{process::Command, sync::watch};

mod devices;
mod history;
mod mcp;
mod writes;

const MAX_BODY_BYTES: usize = 4096;
const HARK_POLL_SECONDS: u64 = 25;
const RBW_TIMEOUT: Duration = Duration::from_secs(30);
// A single-use approval must wait a little: the agent may be in its 202 retry loop when you approve.
const CLAIM_WINDOW: Duration = Duration::from_secs(120);
const IDENTITY_FIELDS: [&str; 14] = [
    "title",
    "first_name",
    "middle_name",
    "last_name",
    "email",
    "phone",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postal_code",
    "country",
    "username",
];
const CARD_FIELDS: [&str; 6] = [
    "cardholder_name",
    "brand",
    "number",
    "exp_month",
    "exp_year",
    "code",
];

struct Config {
    port: u16,
    grant: Duration,
    prompt_seconds: u64,
    wait: Duration,
    rbw: String,
    hark_api: String,
    hark_token_file: String,
    state_dir: String,
    write_timeout: Duration,
}

impl Config {
    fn from_env() -> Self {
        Self {
            port: setting("AGENT_VAULT_PORT", 8787),
            grant: Duration::from_secs(setting("AGENT_VAULT_GRANT_SECONDS", 900)),
            prompt_seconds: setting("AGENT_VAULT_PROMPT_SECONDS", 180),
            wait: Duration::from_secs(setting("AGENT_VAULT_WAIT_SECONDS", 45)),
            rbw: setting("AGENT_VAULT_RBW", "rbw".to_owned()),
            hark_api: setting("AGENT_VAULT_HARK_API", "https://hark.fyi/api/agent".to_owned()),
            hark_token_file: setting(
                "AGENT_VAULT_HARK_TOKEN_FILE",
                "/etc/agent-vault/hark-token".to_owned(),
            ),
            state_dir: setting(
                "AGENT_VAULT_STATE_DIR",
                "/var/lib/agent-vault/pending".to_owned(),
            ),
            write_timeout: Duration::from_secs(setting("AGENT_VAULT_WRITE_SECONDS", 1800)),
        }
    }
}

fn setting<T: std::str::FromStr>(name: &str, default: T) -> T {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

type Key = (String, String);
type ScopedKey = (String, String, String);
type Decision = watch::Receiver<Option<String>>;

#[derive(Clone)]
pub struct Caller {
    scope: String,
    label: Option<String>,
}

impl Caller {
    fn http() -> Self {
        Caller {
            scope: "http".into(),
            label: None,
        }
    }
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Kind {
    #[default]
    Login,
    Card,
    Identity,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Login => "login",
            Kind::Card => "card",
            Kind::Identity => "identity",
        }
    }

    fn rbw_type(self) -> &'static str {
        match self {
            Kind::Login => "Login",
            Kind::Card => "Card",
            Kind::Identity => "Identity",
        }
    }

    fn single_use(self) -> bool {
        self == Kind::Card
    }
}

struct Grant {
    until: Instant,
    uses_left: Option<u32>,
}

impl Grant {
    fn new(single_use: bool, config: &Config) -> Self {
        let now = Instant::now();
        if single_use {
            Grant {
                until: now + CLAIM_WINDOW,
                uses_left: Some(1),
            }
        } else {
            Grant {
                until: now + config.grant,
                uses_left: None,
            }
        }
    }
}

struct Ask {
    title: String,
    style: &'static str,
    /// Seconds to wait for an answer; 0 means the configured prompt time.
    seconds: u64,
    prompt: String,
    single_use: bool,
    log: Value,
}

#[derive(Default)]
struct Approvals {
    grants: HashMap<ScopedKey, Grant>,
    pending: HashMap<ScopedKey, Decision>,
}

impl Approvals {
    fn take_grant(&mut self, key: &ScopedKey) -> bool {
        let Some(grant) = self.grants.get_mut(key) else {
            return false;
        };
        let valid = grant.until > Instant::now();
        let used_up = match grant.uses_left.as_mut() {
            Some(uses) if valid => {
                *uses -= 1;
                *uses == 0
            }
            _ => !valid,
        };
        if used_up {
            self.grants.remove(key);
        }
        valid
    }
}

struct App {
    config: Config,
    hark: reqwest::Client,
    hark_token: String,
    allowed_hosts: [String; 2],
    approvals: Mutex<Approvals>,
    writes: Mutex<HashMap<String, writes::PendingWrite>>,
    write_lock: tokio::sync::Mutex<()>,
    devices: devices::Devices,
}

fn log(fields: Value) {
    let mut line = Map::new();
    line.insert(
        "time".into(),
        humantime::format_rfc3339_seconds(SystemTime::now())
            .to_string()
            .into(),
    );
    if let Value::Object(fields) = fields {
        line.extend(fields);
    }
    println!("{}", Value::Object(line));
}

pub struct Reply {
    status: StatusCode,
    body: Value,
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        (
            self.status,
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(self.body),
        )
            .into_response()
    }
}

fn reply(status: StatusCode, body: Value) -> Reply {
    Reply { status, body }
}

fn error(status: StatusCode, message: &str) -> Reply {
    reply(status, json!({ "error": message }))
}

struct RbwOutput {
    ok: bool,
    stdout: String,
    stderr: String,
}

async fn rbw(app: &App, args: &[&str]) -> RbwOutput {
    rbw_with_input(app, args, None).await
}

async fn rbw_with_input(app: &App, args: &[&str], input: Option<&str>) -> RbwOutput {
    let run = async {
        let mut child = Command::new(&app.config.rbw)
            .args(args)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            use tokio::io::AsyncWriteExt as _;
            stdin.write_all(input.as_bytes()).await?;
        }
        child.wait_with_output().await
    };
    match tokio::time::timeout(RBW_TIMEOUT, run).await {
        Ok(Ok(output)) => RbwOutput {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        },
        _ => RbwOutput {
            ok: false,
            stdout: String::new(),
            stderr: "rbw did not run".into(),
        },
    }
}

async fn vault_unlocked(app: &App) -> bool {
    rbw(app, &["unlocked"]).await.ok
}

fn hostname(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let parsed = if raw.contains("://") {
        url::Url::parse(raw)
    } else {
        url::Url::parse(&format!("https://{raw}"))
    };
    parsed
        .ok()?
        .host_str()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| !host.is_empty())
}

fn is_subdomain(child: &str, parent: &str) -> bool {
    child
        .strip_suffix(parent)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn host_matches(host: &str, uri: &str) -> bool {
    hostname(uri).is_some_and(|uri_host| {
        host == uri_host || is_subdomain(host, &uri_host) || is_subdomain(&uri_host, host)
    })
}

async fn find_entry(
    app: &App,
    url: &str,
    host: &str,
    user: Option<&str>,
) -> Result<Value, Reply> {
    let mut args = vec!["get", "--raw", url];
    args.extend(user);
    let output = rbw(app, &args).await;
    if !output.ok {
        return Err(if output.stderr.to_lowercase().contains("multiple entries") {
            error(
                StatusCode::CONFLICT,
                "Several entries match this site. Send the 'user' field to select one.",
            )
        } else {
            error(StatusCode::NOT_FOUND, "No entry matches this site.")
        });
    }
    let entry: Value = serde_json::from_str(&output.stdout).map_err(|_| {
        error(
            StatusCode::BAD_GATEWAY,
            "rbw returned an entry that is not valid JSON.",
        )
    })?;
    let matches = entry["data"]["uris"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|uri| uri.get("uri").and_then(Value::as_str).or(uri.as_str()))
        .any(|uri| host_matches(host, uri));
    if !matches {
        return Err(error(
            StatusCode::NOT_FOUND,
            "No entry has a website that matches this site.",
        ));
    }
    Ok(entry)
}

async fn find_named(app: &App, kind: Kind, name: Option<&str>) -> Result<Value, Reply> {
    let listed = rbw(app, &["list", "--raw"]).await;
    let items: Vec<Value> = listed
        .ok
        .then(|| serde_json::from_str(&listed.stdout).ok())
        .flatten()
        .ok_or_else(|| error(StatusCode::BAD_GATEWAY, "rbw could not list the vault."))?;

    let of_kind: Vec<&Value> = items
        .iter()
        .filter(|item| item["type"].as_str() == Some(kind.rbw_type()))
        .collect();
    let wanted = name.map(str::to_lowercase);
    let matches: Vec<&Value> = of_kind
        .iter()
        .copied()
        .filter(|item| {
            wanted.as_deref().is_none_or(|wanted| {
                item["name"].as_str().is_some_and(|n| n.to_lowercase() == wanted)
            })
        })
        .collect();
    let available: Vec<&Value> = of_kind.iter().map(|item| &item["name"]).collect();

    let entry_id = match matches.as_slice() {
        [only] => only["id"].as_str().unwrap_or_default(),
        [] => {
            return Err(reply(
                StatusCode::NOT_FOUND,
                json!({ "error": format!("No {} item has this name.", kind.as_str()), "available": available }),
            ));
        }
        _ => {
            return Err(reply(
                StatusCode::CONFLICT,
                json!({ "error": format!("Several {} items match. Send 'name' with one of these.", kind.as_str()), "available": available }),
            ));
        }
    };

    let fetched = rbw(app, &["get", "--raw", entry_id]).await;
    let entry: Value = fetched
        .ok
        .then(|| serde_json::from_str(&fetched.stdout).ok())
        .flatten()
        .ok_or_else(|| error(StatusCode::BAD_GATEWAY, "rbw could not read the item."))?;
    let shape_key = if kind == Kind::Card { "number" } else { "first_name" };
    if entry["id"].as_str() != Some(entry_id) || entry["data"].get(shape_key).is_none() {
        return Err(error(
            StatusCode::BAD_GATEWAY,
            "rbw returned a different item than the one requested.",
        ));
    }
    Ok(entry)
}

fn last4(number: &str) -> String {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    digits[digits.len().saturating_sub(4)..].iter().collect()
}

fn describe(kind: Kind, host: &str, entry: &Value, reason: &str) -> (&'static str, String) {
    let name = entry["name"].as_str().unwrap_or("?");
    let data = &entry["data"];
    let text = |key: &str| data[key].as_str().filter(|value| !value.is_empty());
    let (title, summary) = match kind {
        Kind::Login => (
            "Agent wants a password",
            format!("{name} ({})", text("username").unwrap_or("no username")),
        ),
        Kind::Card => (
            "Agent wants a card (one use)",
            format!(
                "card {name} ({} •••• {})",
                text("brand").unwrap_or("card"),
                last4(text("number").unwrap_or(""))
            ),
        ),
        Kind::Identity => ("Agent wants identity info", format!("identity {name}")),
    };
    let prompt = format!("{host}: {summary}. Reason: {reason}")
        .chars()
        .take(240)
        .collect();
    (title, prompt)
}

fn release(kind: Kind, entry: &Value) -> Value {
    let data = &entry["data"];
    let mut released = Map::new();
    released.insert("name".into(), entry["name"].clone());
    let fields: &[&str] = match kind {
        Kind::Login => &["username", "password"],
        Kind::Card => &CARD_FIELDS,
        Kind::Identity => &IDENTITY_FIELDS,
    };
    for field in fields {
        released.insert((*field).into(), data[*field].clone());
    }
    Value::Object(released)
}

async fn hark(app: &App, method: Method, path: &str, body: Option<Value>) -> Result<Value, String> {
    let fail = |detail: String| format!("Hark {method} {path}: {detail}");
    let mut request = app
        .hark
        .request(method.clone(), format!("{}{path}", app.config.hark_api))
        .bearer_auth(&app.hark_token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.map_err(|e| fail(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        let detail: String = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
        return Err(fail(format!("HTTP {}: {}", status.as_u16(), detail.trim())));
    }
    response.json().await.map_err(|e| fail(e.to_string()))
}

async fn ask_user(app: &App, ask: &Ask, hark_id: &Mutex<Option<String>>) -> Result<String, String> {
    let created = hark(
        app,
        Method::POST,
        "/interactions",
        Some(json!({
            "title": ask.title,
            "prompt": ask.prompt,
            "kind": "approval",
            "presentation": "live_activity",
            "style": ask.style,
            "primaryLabel": "Approve",
            "secondaryLabel": "Deny",
            "expiresInSeconds": ask_seconds(app, ask),
        })),
    )
    .await?;
    let id = created["interaction"]["id"]
        .as_str()
        .ok_or("Hark returned no interaction ID")?
        .to_owned();
    *hark_id.lock().unwrap() = Some(id.clone());

    if created["accepted"].as_u64().unwrap_or(0) == 0 {
        let _ = hark(app, Method::POST, &format!("/interactions/{id}/cancel"), Some(json!({}))).await;
        return Ok("undelivered".into());
    }

    let deadline = Instant::now() + Duration::from_secs(ask_seconds(app, ask) + 10);
    let wait_path = format!("/interactions/{id}/wait?timeout={HARK_POLL_SECONDS}");
    while Instant::now() < deadline {
        let result = hark(app, Method::GET, &wait_path, None).await?;
        match result["interaction"]["status"].as_str() {
            Some("pending") | None => continue,
            Some(status) => return Ok(status.to_owned()),
        }
    }
    Ok("expired".into())
}

async fn run_approval(
    app: Arc<App>,
    key: ScopedKey,
    decision: watch::Sender<Option<String>>,
    ask: Ask,
) {
    let status = decide(&app, &key, &ask).await;
    {
        let mut approvals = app.approvals.lock().unwrap();
        if status == "approved" {
            let now = Instant::now();
            approvals.grants.retain(|_, grant| grant.until > now);
            approvals
                .grants
                .insert(key.clone(), Grant::new(ask.single_use, &app.config));
        }
        approvals.pending.remove(&key);
    }
    let mut line = ask.log;
    line["event"] = "decision".into();
    line["status"] = status.clone().into();
    log(line);
    decision.send_replace(Some(status));
}

fn ask_seconds(app: &App, ask: &Ask) -> u64 {
    if ask.seconds > 0 { ask.seconds } else { app.config.prompt_seconds }
}

async fn decide(app: &App, key: &ScopedKey, ask: &Ask) -> String {
    let (status, by) = decide_by(app, key, ask).await;
    history::record(&app.devices.data_dir, &ask.title, &ask.prompt, &status, &by);
    status
}

async fn decide_by(app: &App, key: &ScopedKey, ask: &Ask) -> (String, String) {
    let item = writes::random_id();
    let prompt_time = Duration::from_secs(ask_seconds(app, ask));
    let mut on_page = Some(app.devices.open(&item, &ask.title, &ask.prompt, prompt_time));
    let page_answer = async |on_page: &mut Option<tokio::sync::oneshot::Receiver<(String, String)>>| match on_page {
        Some(receiver) => receiver.await.ok(),
        None => std::future::pending().await,
    };
    let hark_id = Mutex::new(None);
    let from_hark = ask_user(app, ask, &hark_id);
    tokio::pin!(from_hark);

    let status = tokio::select! {
        answer = &mut from_hark => match answer {
            Ok(status) if status != "undelivered" => {
                let by = if matches!(status.as_str(), "approved" | "denied") { "phone" } else { "" };
                (status, by.to_owned())
            }
            other => {
                if let Err(message) = other {
                    log(json!({ "event": "hark_error", "host": key.1, "error": message }));
                }
                match tokio::time::timeout(prompt_time, page_answer(&mut on_page)).await {
                    Ok(Some(answer)) => answer,
                    _ => ("expired".into(), String::new()),
                }
            }
        },
        Some(answer) = page_answer(&mut on_page) => {
            let id = hark_id.lock().unwrap().clone();
            if let Some(id) = id {
                let _ = hark(app, Method::POST, &format!("/interactions/{id}/cancel"), Some(json!({}))).await;
            }
            answer
        }
    };
    app.devices.close(&item);
    status
}

async fn approval(app: &Arc<App>, caller: &Caller, key: Key, mut ask: Ask) -> Option<String> {
    let key = (caller.scope.clone(), key.0, key.1);
    if let Some(label) = &caller.label {
        ask.prompt = format!("[{label}] {}", ask.prompt).chars().take(240).collect();
        ask.log["caller"] = label.clone().into();
    }
    let mut decision = {
        let mut approvals = app.approvals.lock().unwrap();
        if approvals.take_grant(&key) {
            history::record(&app.devices.data_dir, &ask.title, &ask.prompt, "approved", "earlier approval");
            return Some("approved".into());
        }
        match approvals.pending.get(&key).cloned() {
            Some(decision) => decision,
            None => {
                let (sender, receiver) = watch::channel(None);
                approvals.pending.insert(key.clone(), receiver.clone());
                tokio::spawn(run_approval(app.clone(), key.clone(), sender, ask));
                receiver
            }
        }
    };
    let waited = tokio::time::timeout(app.config.wait, decision.wait_for(Option::is_some)).await;
    let status = waited.ok()?.ok()?.clone()?;
    if status != "approved" {
        return Some(status);
    }
    let claimed = app.approvals.lock().unwrap().take_grant(&key);
    Some(if claimed { status } else { "used".into() })
}

#[derive(Deserialize)]
struct SecretRequest {
    #[serde(rename = "type", default)]
    kind: Kind,
    url: Option<String>,
    name: Option<String>,
    user: Option<String>,
    reason: Option<String>,
    #[serde(default)]
    totp: bool,
}

async fn secret(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    secret_as(app, Caller::http(), body).await
}

async fn secret_as(app: Arc<App>, caller: Caller, body: Bytes) -> Reply {
    let Ok(request) = serde_json::from_slice::<SecretRequest>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            "Send a JSON body of at most 4 KiB. 'type' is login, card, or identity.",
        );
    };
    let kind = request.kind;

    let url = request.url.as_deref().unwrap_or("").trim();
    let url = if url.contains("://") {
        url.to_owned()
    } else {
        format!("https://{url}")
    };
    let user = request.user.as_deref().map(str::trim).filter(|u| !u.is_empty());
    let name = request
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if name.is_some_and(|n| n.chars().count() > 200) {
        return error(StatusCode::BAD_REQUEST, "'name' must be at most 200 characters.");
    }
    let reason: String = request
        .reason
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect();
    let Some(host) = hostname(&url).filter(|_| !reason.is_empty()) else {
        return error(
            StatusCode::BAD_REQUEST,
            "Send 'url' (the page where the values go) and 'reason'.",
        );
    };

    if !vault_unlocked(&app).await {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "The vault is locked. Ask the user to run 'agent-vault unlock'.",
        );
    }

    let found = match kind {
        Kind::Login => find_entry(&app, &url, &host, user).await,
        Kind::Card | Kind::Identity => find_named(&app, kind, name).await,
    };
    let entry = match found {
        Ok(entry) => entry,
        Err(response) => return response,
    };
    let entry_id = entry["id"].as_str().unwrap_or("").to_owned();
    log(json!({ "event": "request", "type": kind.as_str(), "host": host, "entry": entry["name"], "reason": reason }));

    let (title, prompt) = describe(kind, &host, &entry, &reason);
    let ask = Ask {
        title: title.into(),
        style: "signal",
        seconds: 0,
        prompt,
        single_use: kind.single_use(),
        log: json!({ "type": kind.as_str(), "host": host, "entry": entry["name"] }),
    };
    match approval(&app, &caller, (host.clone(), entry_id.clone()), ask).await {
        None => {
            return reply(
                StatusCode::ACCEPTED,
                json!({ "status": "pending", "retry": "Send the same request again to keep waiting." }),
            );
        }
        Some(status) if status == "used" => {
            return reply(
                StatusCode::FORBIDDEN,
                json!({ "status": status, "error": "This one-use approval was already used. Send a new request." }),
            );
        }
        Some(status) if status != "approved" => {
            return reply(
                StatusCode::FORBIDDEN,
                json!({ "status": status, "error": "The user did not approve this request." }),
            );
        }
        Some(_) => {}
    }

    let mut released = release(kind, &entry);
    if kind == Kind::Login
        && request.totp
        && entry["data"]["totp"].as_str().is_some_and(|t| !t.is_empty())
    {
        let code = rbw(&app, &["code", &entry_id]).await;
        if code.ok {
            released["totp"] = code.stdout.trim().into();
        }
    }
    log(json!({ "event": "released", "type": kind.as_str(), "host": host, "entry": entry["name"] }));
    reply(StatusCode::OK, released)
}

#[derive(Deserialize)]
struct DeployApproval {
    title: String,
    prompt: String,
}

/// Approvals for `agent-vault-deploy` (root): the same path as agent requests, so the INSTALL
/// prompt reaches Hark and the paired desktops. Only root can reach the socket.
async fn approve_deploy(State(app): State<Arc<App>>, Json(request): Json<DeployApproval>) -> Reply {
    let ask = Ask {
        title: request.title.chars().take(80).collect(),
        style: "shell",
        seconds: 840,
        prompt: request.prompt.chars().take(240).collect(),
        single_use: true,
        log: json!({ "type": "deploy" }),
    };
    log(json!({ "event": "request", "type": "deploy", "prompt": ask.prompt }));
    let status = decide(&app, &("root".into(), "deploy".into(), String::new()), &ask).await;
    log(json!({ "event": "decision", "type": "deploy", "status": status }));
    reply(StatusCode::OK, json!({ "status": status }))
}

async fn serve_deploy_socket(app: Arc<App>) {
    let path = std::path::PathBuf::from(setting("AGENT_VAULT_DEPLOY_SOCKET", "/run/agent-vault/deploy.sock".to_owned()));
    let _ = std::fs::remove_file(&path);
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(e) => {
            log(json!({ "event": "deploy_socket_failed", "error": e.to_string() }));
            return;
        }
    };
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    let router = Router::new().route("/approve", post(approve_deploy)).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state(app);
    if let Err(e) = axum::serve(listener, router).await {
        log(json!({ "event": "deploy_socket_failed", "error": e.to_string() }));
    }
}

async fn hark_token_watch(app: Arc<App>) {
    const WARN_BEFORE: Duration = Duration::from_secs(7 * 86_400);
    let mut tick = tokio::time::interval(Duration::from_secs(86_400));
    loop {
        tick.tick().await;
        let status = match hark(&app, Method::GET, "/auth/status", None).await {
            Ok(status) => status,
            Err(message) => {
                log(json!({ "event": "hark_token_error", "error": message, "hint": "Run 'agent-vault hark-token' over SSH." }));
                continue;
            }
        };
        let Some(expires) = status["token"]["expiresAt"]
            .as_str()
            .and_then(|at| humantime::parse_rfc3339_weak(at).ok())
        else {
            continue;
        };
        let left = expires.duration_since(SystemTime::now()).unwrap_or_default();
        if left > WARN_BEFORE {
            continue;
        }
        let days = left.as_secs() / 86_400;
        log(json!({ "event": "hark_token_expiring", "days_left": days }));
        let body = format!(
            "The agent-vault Hark token expires in {days} days. After that, agents cannot get passwords. Run 'agent-vault hark-token' over SSH to renew it."
        );
        if let Err(message) = hark(&app, Method::POST, "/notifications", Some(json!({ "title": "agent-vault", "body": body }))).await {
            log(json!({ "event": "hark_error", "error": message }));
        }
    }
}

async fn revoke(State(app): State<Arc<App>>) -> Reply {
    app.approvals.lock().unwrap().grants.clear();
    log(json!({ "event": "revoke_all" }));
    reply(StatusCode::OK, json!({ "ok": true }))
}

async fn health(State(app): State<Arc<App>>) -> Reply {
    reply(
        StatusCode::OK,
        json!({ "ok": true, "unlocked": vault_unlocked(&app).await }),
    )
}

async fn trusted_only(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let local_host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| app.allowed_hosts.iter().any(|allowed| allowed == value));
    if !local_host || headers.contains_key(header::ORIGIN) {
        return error(
            StatusCode::FORBIDDEN,
            "Requests from web pages are not accepted.",
        )
        .into_response();
    }
    next.run(request).await
}

async fn shutdown() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let config = Config::from_env();
    let hark_token = match std::fs::read_to_string(&config.hark_token_file) {
        Ok(token) if !token.trim().is_empty() => token.trim().to_owned(),
        _ => {
            eprintln!("Missing Hark token: {}", config.hark_token_file);
            std::process::exit(1);
        }
    };
    let hark = reqwest::Client::builder()
        .user_agent(concat!("agent-vault/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(HARK_POLL_SECONDS + 10))
        .pool_idle_timeout(Duration::from_secs(300))
        .tcp_keepalive(Duration::from_secs(60))
        .build()
        .expect("HTTP client");
    let port = config.port;
    let app = Arc::new(App {
        allowed_hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
        config,
        hark,
        hark_token,
        approvals: Mutex::default(),
        writes: Mutex::default(),
        write_lock: tokio::sync::Mutex::new(()),
        devices: devices::Devices::new(std::path::PathBuf::from(setting(
            "AGENT_VAULT_DATA_DIR",
            "/var/lib/agent-vault".to_owned(),
        )))
        .unwrap_or_else(|e| {
            eprintln!("Cannot start device approvals: {e}");
            std::process::exit(1);
        }),
    });
    let iroh = devices::serve(app.clone()).await;
    match writes::prepare_state_dir(&app.config.state_dir) {
        Ok(0) => {}
        Ok(kept) => log(json!({ "event": "kept_changes", "count": kept, "hint": "Run 'agent-vault pending'." })),
        Err(e) => {
            eprintln!("Cannot use {}: {e}", app.config.state_dir);
            std::process::exit(1);
        }
    }
    tokio::spawn(writes::report_interrupted(app.clone()));
    tokio::spawn(writes::expire_loop(app.clone()));
    tokio::spawn(hark_token_watch(app.clone()));
    tokio::spawn(serve_deploy_socket(app.clone()));

    let stop = tokio_util::sync::CancellationToken::new();
    let mcp_app = app.clone();
    let mcp_service = rmcp::transport::streamable_http_server::StreamableHttpService::new(
        move || Ok(mcp::VaultMcp::new(mcp_app.clone())),
        Arc::new(rmcp::transport::streamable_http_server::session::local::LocalSessionManager::default()),
        rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default()
            .with_max_request_body_bytes(MAX_BODY_BYTES * 4)
            .with_cancellation_token(stop.child_token()),
    );

    let router = Router::new()
        .nest_service("/mcp", mcp_service)
        .route("/health", get(health))
        .route("/secret", post(secret))
        .route("/revoke", post(revoke))
        .route("/change", post(writes::change))
        .route("/create", post(writes::create))
        .route("/confirm", post(writes::confirm))
        .route("/cancel", post(writes::cancel))
        .fallback(|| async { error(StatusCode::NOT_FOUND, "Not found.") })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(app.clone(), trusted_only))
        .with_state(app.clone());

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap_or_else(|e| {
            eprintln!("Cannot listen on 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        });
    log(json!({ "event": "listening", "port": port, "grant_seconds": app.config.grant.as_secs() }));
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown().await;
            stop.cancel();
            // Close the iroh connections so paired apps reconnect at once instead of waiting
            // for an idle timeout.
            if let Some(router) = iroh {
                let _ = tokio::time::timeout(Duration::from_secs(3), router.shutdown()).await;
            }
        })
        .await
        .expect("server");
}
