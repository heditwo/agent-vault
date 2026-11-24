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

const MAX_BODY_BYTES: usize = 4096;
const HARK_POLL_SECONDS: u64 = 25;
const RBW_TIMEOUT: Duration = Duration::from_secs(30);

struct Config {
    port: u16,
    grant: Duration,
    prompt_seconds: u64,
    wait: Duration,
    rbw: String,
    hark_api: String,
    hark_token_file: String,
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
type Decision = watch::Receiver<Option<String>>;

#[derive(Default)]
struct Approvals {
    grants: HashMap<Key, Instant>,
    pending: HashMap<Key, Decision>,
}

struct App {
    config: Config,
    hark: reqwest::Client,
    hark_token: String,
    allowed_hosts: [String; 2],
    approvals: Mutex<Approvals>,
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

fn reply(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}

fn error(status: StatusCode, message: &str) -> Response {
    reply(status, json!({ "error": message }))
}

struct RbwOutput {
    ok: bool,
    stdout: String,
    stderr: String,
}

async fn rbw(app: &App, args: &[&str]) -> RbwOutput {
    let run = Command::new(&app.config.rbw)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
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
) -> Result<Value, Response> {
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

async fn ask_user(app: &App, host: &str, entry: &Value, reason: &str) -> Result<String, String> {
    let name = entry["name"].as_str().unwrap_or("?");
    let username = entry["data"]["username"]
        .as_str()
        .filter(|username| !username.is_empty())
        .unwrap_or("no username");
    let prompt: String = format!("{host}: {name} ({username}). Reason: {reason}")
        .chars()
        .take(240)
        .collect();

    let created = hark(
        app,
        Method::POST,
        "/interactions",
        Some(json!({
            "title": "Agent wants a password",
            "prompt": prompt,
            "kind": "approval",
            "presentation": "live_activity",
            "style": "signal",
            "primaryLabel": "Approve",
            "secondaryLabel": "Deny",
            "expiresInSeconds": app.config.prompt_seconds,
        })),
    )
    .await?;
    let id = created["interaction"]["id"]
        .as_str()
        .ok_or("Hark returned no interaction ID")?
        .to_owned();

    if created["accepted"].as_u64().unwrap_or(0) == 0 {
        let _ = hark(app, Method::POST, &format!("/interactions/{id}/cancel"), Some(json!({}))).await;
        return Ok("undelivered".into());
    }

    let deadline = Instant::now() + Duration::from_secs(app.config.prompt_seconds + 10);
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
    key: Key,
    decision: watch::Sender<Option<String>>,
    entry: Value,
    reason: String,
) {
    let host = key.0.clone();
    let status = ask_user(&app, &host, &entry, &reason)
        .await
        .unwrap_or_else(|message| {
            log(json!({ "event": "hark_error", "host": host, "error": message }));
            "error".into()
        });
    {
        let mut approvals = app.approvals.lock().unwrap();
        if status == "approved" {
            let now = Instant::now();
            approvals.grants.retain(|_, until| *until > now);
            approvals.grants.insert(key.clone(), now + app.config.grant);
        }
        approvals.pending.remove(&key);
    }
    log(json!({ "event": "decision", "host": host, "entry": entry["name"], "status": status }));
    decision.send_replace(Some(status));
}

async fn approval(app: &Arc<App>, key: Key, entry: &Value, reason: &str) -> Option<String> {
    let mut decision = {
        let mut approvals = app.approvals.lock().unwrap();
        if approvals
            .grants
            .get(&key)
            .is_some_and(|until| *until > Instant::now())
        {
            return Some("approved".into());
        }
        match approvals.pending.get(&key).cloned() {
            Some(decision) => decision,
            None => {
                let (sender, receiver) = watch::channel(None);
                approvals.pending.insert(key.clone(), receiver.clone());
                tokio::spawn(run_approval(
                    app.clone(),
                    key,
                    sender,
                    entry.clone(),
                    reason.to_owned(),
                ));
                receiver
            }
        }
    };
    let waited = tokio::time::timeout(app.config.wait, decision.wait_for(Option::is_some)).await;
    waited.ok()?.ok()?.clone()
}

#[derive(Deserialize)]
struct SecretRequest {
    url: Option<String>,
    user: Option<String>,
    reason: Option<String>,
    #[serde(default)]
    totp: bool,
}

async fn secret(State(app): State<Arc<App>>, body: Bytes) -> Response {
    let Ok(request) = serde_json::from_slice::<SecretRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "Send a JSON body of at most 4 KiB.");
    };

    let url = request.url.as_deref().unwrap_or("").trim();
    let url = if url.contains("://") {
        url.to_owned()
    } else {
        format!("https://{url}")
    };
    let user = request.user.as_deref().map(str::trim).filter(|u| !u.is_empty());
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
            "Send 'url' (the sign-in page) and 'reason'.",
        );
    };

    if !vault_unlocked(&app).await {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "The vault is locked. Ask the user to run 'agent-vault unlock'.",
        );
    }

    let entry = match find_entry(&app, &url, &host, user).await {
        Ok(entry) => entry,
        Err(response) => return response,
    };
    let entry_id = entry["id"].as_str().unwrap_or("").to_owned();
    log(json!({ "event": "request", "host": host, "entry": entry["name"], "reason": reason }));

    match approval(&app, (host.clone(), entry_id.clone()), &entry, &reason).await {
        None => {
            return reply(
                StatusCode::ACCEPTED,
                json!({ "status": "pending", "retry": "Send the same request again to keep waiting." }),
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

    let data = &entry["data"];
    let mut released = json!({
        "name": entry["name"],
        "username": data["username"],
        "password": data["password"],
    });
    if request.totp && data["totp"].as_str().is_some_and(|t| !t.is_empty()) {
        let code = rbw(&app, &["code", &entry_id]).await;
        if code.ok {
            released["totp"] = code.stdout.trim().into();
        }
    }
    log(json!({ "event": "released", "host": host, "entry": entry["name"] }));
    reply(StatusCode::OK, released)
}

async fn revoke(State(app): State<Arc<App>>) -> Response {
    app.approvals.lock().unwrap().grants.clear();
    log(json!({ "event": "revoke_all" }));
    reply(StatusCode::OK, json!({ "ok": true }))
}

async fn health(State(app): State<Arc<App>>) -> Response {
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
        );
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
    });

    let router = Router::new()
        .route("/health", get(health))
        .route("/secret", post(secret))
        .route("/revoke", post(revoke))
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
        .with_graceful_shutdown(shutdown())
        .await
        .expect("server");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_same_host_and_subdomains() {
        assert!(host_matches("github.com", "https://github.com"));
        assert!(host_matches("github.com", "github.com"));
        assert!(host_matches("gist.github.com", "https://github.com/login"));
        assert!(host_matches("github.com", "https://www.github.com"));
    }

    #[test]
    fn rejects_lookalike_hosts() {
        assert!(!host_matches("evilgithub.com", "https://github.com"));
        assert!(!host_matches("github.com.evil.com", "https://github.com"));
        assert!(!host_matches("github.com", "https://github.com.evil.com"));
        assert!(!host_matches("github.com", ""));
    }
}
