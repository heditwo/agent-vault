//! The control socket: where the person logs in, unlocks and locks the vault, sees the
//! changes that were not saved, and pairs devices, with the `agent-vault` subcommands (see
//! `cli`). The master password comes only here. It never goes to the MCP server, which every
//! program on the machine can call.
//!
//! The directory of the socket has mode 0700 and the socket has mode 0600, so other users
//! cannot connect. A program that runs as the same user can connect. What protects the vault
//! from such a program is that it does not know the master password, and the limit on wrong
//! passwords in `vault`. For the same reason, the two routes that give more than a lock or a
//! sync need the master password in the request, also when the vault is unlocked:
//! `/pending/show` shows passwords, and `/devices/add` gives a new device the power to approve
//! requests and to unlock.

use std::{fs, io, os::unix::fs::PermissionsExt as _, path::Path, sync::Arc};

use agent_vault_protocol::Password;
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tokio::net::UnixListener;

use crate::{
    app::App,
    files,
    github::{self, Checked},
    http::{self, MAX_BODY_BYTES},
    log,
    reply::Reply,
    vault::{DEFAULT_SERVER, LoginError, TwoFactor, UnlockError, VaultState},
};

#[derive(Deserialize)]
struct LoginRequest {
    server: Option<String>,
    email: String,
    password: Password,
    two_factor_method: Option<String>,
    two_factor_code: Option<String>,
    new_device_code: Option<String>,
}

#[derive(Deserialize)]
struct RegisterRequest {
    server: Option<String>,
    email: String,
    client_id: String,
    client_secret: String,
}

#[derive(Deserialize)]
struct UnlockRequest {
    password: Password,
}

#[derive(Deserialize)]
struct ShowRequest {
    id: String,
    password: Password,
}

#[derive(Deserialize)]
struct ClearRequest {
    id: Option<String>,
    #[serde(default)]
    all: bool,
}

#[derive(Deserialize)]
struct AddDeviceRequest {
    #[serde(default)]
    name: String,
    password: Password,
}

#[derive(Deserialize)]
struct RemoveDeviceRequest {
    name: String,
}

fn parse<T: DeserializeOwned>(body: &Bytes, usage: &str) -> Result<T, Reply> {
    serde_json::from_slice(body).map_err(|_| Reply::bad_request(usage))
}

fn either(result: Result<Reply, Reply>) -> Reply {
    result.unwrap_or_else(|reply| reply)
}

/// Sets a request body that can hold a secret to zero. This is possible only when no other part
/// of the server shares its buffer. A shared buffer keeps the bytes until the server uses it again.
fn wipe_body(body: Bytes) {
    if let Ok(mut body) = body.try_into_mut() {
        body.fill(0);
    }
}

async fn state(app: &App) -> Reply {
    let (server, email) = app.vault.account().unzip();
    Reply::ok(json!({
        "state": app.vault.state().await.as_str(),
        "server": server,
        "email": email,
        "login_refused": app.vault.login_refused(),
        "github": app.github.has_token(),
        "fingerprint": app.devices.fingerprint(),
        "devices": app.devices.paired().into_iter().map(|device| device.name).collect::<Vec<_>>(),
    }))
}

fn server_of(app: &App, requested: Option<String>) -> String {
    requested
        .filter(|server| !server.trim().is_empty())
        .or_else(|| app.vault.account().map(|(server, _)| server))
        .unwrap_or_else(|| DEFAULT_SERVER.to_owned())
}

fn login_refused(error: LoginError) -> Reply {
    let message = error.message();
    match error {
        LoginError::BadRequest(_) => Reply::bad_request(&message),
        LoginError::WrongPassword(_)
        | LoginError::WrongCode
        | LoginError::WrongNewDeviceCode
        | LoginError::WrongApiKey => Reply::error(StatusCode::UNAUTHORIZED, &message),
        LoginError::NewDeviceCodeRequired => {
            Reply::new(StatusCode::UNAUTHORIZED, json!({ "error": message, "new_device_code": true }))
        }
        LoginError::TwoFactorRequired(method) => {
            Reply::new(StatusCode::UNAUTHORIZED, json!({ "error": message, "two_factor": method.as_str() }))
        }
        LoginError::RegistrationRequired => {
            Reply::new(StatusCode::FORBIDDEN, json!({ "error": message, "register": true }))
        }
        LoginError::TwoFactorUnsupported => Reply::error(StatusCode::FORBIDDEN, &message),
        LoginError::Failed(_) => Reply::error(StatusCode::BAD_GATEWAY, &message),
    }
}

async fn login(app: &Arc<App>, body: &Bytes) -> Result<Reply, Reply> {
    let request: LoginRequest = parse(body, "Send 'email' and 'password', and 'server' for a server of your own.")?;
    let two_factor = match (request.two_factor_method.as_deref(), request.two_factor_code.as_deref()) {
        (None, None) => None,
        (Some(method), Some(code)) => Some((
            TwoFactor::parse(method).ok_or_else(|| Reply::bad_request("'two_factor_method' is not known."))?,
            code.trim(),
        )),
        _ => return Err(Reply::bad_request("Send 'two_factor_method' and 'two_factor_code' together.")),
    };
    let server = server_of(app, request.server);
    let new_device_code = request.new_device_code.as_deref().map(str::trim).filter(|code| !code.is_empty());
    app.vault
        .login(&server, &request.email, request.password.expose(), two_factor, new_device_code)
        .await
        .map_err(login_refused)?;
    Ok(state(app).await)
}

async fn register(app: &Arc<App>, body: &Bytes) -> Result<Reply, Reply> {
    let request: RegisterRequest = parse(body, "Send 'email', 'client_id' and 'client_secret'.")?;
    let server = server_of(app, request.server);
    app.vault
        .register(&server, &request.email, &request.client_id, &request.client_secret)
        .await
        .map_err(login_refused)?;
    log::event(json!({ "event": "registered", "server": server }));
    Ok(Reply::ok(json!({ "ok": true })))
}

fn unlock_refused(error: UnlockError) -> Reply {
    let message = error.message();
    match error {
        UnlockError::NotLoggedIn => Reply::error(StatusCode::CONFLICT, &message),
        UnlockError::WrongPassword => Reply::error(StatusCode::UNAUTHORIZED, &message),
        UnlockError::TooManyAttempts { retry_in } => Reply::new(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "error": message, "retry_in": retry_in.as_secs().max(1) }),
        ),
        UnlockError::Failed(_) => Reply::error(StatusCode::INTERNAL_SERVER_ERROR, &message),
    }
}

async fn unlock(app: &Arc<App>, body: &Bytes) -> Result<Reply, Reply> {
    let request: UnlockRequest = parse(body, "Send 'password'.")?;
    app.vault.unlock(request.password.expose()).await.map_err(unlock_refused)?;
    let sync = app.clone();
    tokio::spawn(async move { sync.vault.sync().await });
    Ok(state(app).await)
}

async fn lock(app: &App) -> Reply {
    app.vault.lock().await;
    state(app).await
}

async fn sync(app: &App) -> Reply {
    match app.vault.try_sync().await {
        Ok(()) => state(app).await,
        Err(message) => Reply::error(StatusCode::BAD_GATEWAY, &message),
    }
}

/// `agent-vault desktop-update`: gets the newest desktop build now.
async fn desktop_update(app: &App) -> Reply {
    match github::check_and_log(app).await {
        Ok(Checked::NoToken) => Reply::error(
            StatusCode::CONFLICT,
            "There is no GitHub token, so the broker gets no desktop builds. Run 'agent-vault github-token'.",
        ),
        Ok(Checked::UpToDate { commit, release }) => {
            Reply::ok(json!({ "result": "up_to_date", "commit": commit, "release": release }))
        }
        Ok(Checked::Fetched { commit, release }) => {
            Reply::ok(json!({ "result": "fetched", "commit": commit, "release": release }))
        }
        Ok(Checked::Older { commit, release }) => {
            Reply::ok(json!({ "result": "older", "commit": commit, "release": release }))
        }
        Err(message) => Reply::error(StatusCode::BAD_GATEWAY, &message),
    }
}

async fn show_pending(app: &App, body: &Bytes) -> Result<Reply, Reply> {
    let request: ShowRequest = parse(body, "Send 'id' and 'password'.")?;
    if app.vault.state().await != VaultState::Unlocked {
        return Err(Reply::error(
            StatusCode::SERVICE_UNAVAILABLE,
            "The vault is locked. Run 'agent-vault unlock' first: the passwords are encrypted with the vault key.",
        ));
    }
    app.vault.check_password(request.password.expose()).await.map_err(unlock_refused)?;
    drop(request.password);
    let shown = app.writes.show(&app.vault, request.id.trim())?;
    log::event(json!({ "event": "pending_shown", "write_id": shown["id"] }));
    Ok(Reply::ok(shown))
}

fn clear_pending(app: &App, body: &Bytes) -> Result<Reply, Reply> {
    let request: ClearRequest = parse(body, "Send 'id', or 'all': true.")?;
    let id = match (request.id.as_deref().map(str::trim), request.all) {
        (Some(id), false) => Some(id),
        (None, true) => None,
        _ => return Err(Reply::bad_request("Send 'id', or 'all': true.")),
    };
    let deleted = app.writes.clear(id)?;
    Ok(Reply::ok(json!({ "deleted": deleted })))
}

async fn add_device(app: &App, body: &Bytes) -> Result<Reply, Reply> {
    let request: AddDeviceRequest = parse(body, "Send 'password', and 'name' for the device.")?;
    app.vault.check_password(request.password.expose()).await.map_err(unlock_refused)?;
    drop(request.password);
    let ticket = app
        .devices
        .issue_ticket(&request.name)
        .await
        .map_err(|message| Reply::error(StatusCode::INTERNAL_SERVER_ERROR, &message))?;
    Ok(Reply::ok(json!({ "ticket": ticket, "fingerprint": app.devices.fingerprint(), "valid_minutes": 10 })))
}

async fn remove_device(app: &App, body: &Bytes) -> Result<Reply, Reply> {
    let request: RemoveDeviceRequest = parse(body, "Send 'name'.")?;
    let removed = app
        .devices
        .remove(&request.name)
        .await
        .map_err(|message| Reply::error(StatusCode::INTERNAL_SERVER_ERROR, &message))?;
    if removed == 0 {
        return Err(Reply::error(
            StatusCode::NOT_FOUND,
            &format!("No device has the name '{}'. See 'agent-vault device list'.", request.name),
        ));
    }
    Ok(Reply::ok(json!({ "removed": removed })))
}

/// `endpoint` is the start of the device's key.
fn list_devices(app: &App) -> Reply {
    let devices: Vec<_> = app
        .devices
        .paired()
        .into_iter()
        .map(|device| {
            json!({
                "name": device.name,
                "endpoint": device.endpoint.fmt_short().to_string(),
                "added": device.created,
                "passkey": device.passkey,
            })
        })
        .collect();
    Reply::ok(devices.into())
}

/// Makes the directory for the socket if it is missing, and replaces a socket that an earlier
/// run left. A socket that answers belongs to a broker that runs: that one stays.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        files::create_private_dir(dir)?;
    }
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "another broker uses this socket"));
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub async fn serve(app: Arc<App>, listener: UnixListener) {
    let router = Router::new()
        .route("/state", get(|State(app): State<Arc<App>>| async move { state(&app).await }))
        .route(
            "/login",
            post(|State(app): State<Arc<App>>, body: Bytes| async move {
                let reply = either(login(&app, &body).await);
                wipe_body(body);
                reply
            }),
        )
        .route(
            "/register",
            post(|State(app): State<Arc<App>>, body: Bytes| async move {
                let reply = either(register(&app, &body).await);
                wipe_body(body);
                reply
            }),
        )
        .route(
            "/unlock",
            post(|State(app): State<Arc<App>>, body: Bytes| async move {
                let reply = either(unlock(&app, &body).await);
                wipe_body(body);
                reply
            }),
        )
        .route("/lock", post(|State(app): State<Arc<App>>| async move { lock(&app).await }))
        .route("/sync", post(|State(app): State<Arc<App>>| async move { sync(&app).await }))
        .route("/revoke", post(|State(app): State<Arc<App>>| async move { http::revoke_all(&app) }))
        .route("/desktop-update", post(|State(app): State<Arc<App>>| async move { desktop_update(&app).await }))
        .route("/pending", get(|State(app): State<Arc<App>>| async move { Reply::ok(app.writes.list().into()) }))
        .route(
            "/pending/show",
            post(|State(app): State<Arc<App>>, body: Bytes| async move {
                let reply = either(show_pending(&app, &body).await);
                wipe_body(body);
                reply
            }),
        )
        .route(
            "/pending/clear",
            post(|State(app): State<Arc<App>>, body: Bytes| async move { either(clear_pending(&app, &body)) }),
        )
        .route("/devices", get(|State(app): State<Arc<App>>| async move { list_devices(&app) }))
        .route(
            "/devices/add",
            post(|State(app): State<Arc<App>>, body: Bytes| async move {
                let reply = either(add_device(&app, &body).await);
                wipe_body(body);
                reply
            }),
        )
        .route(
            "/devices/remove",
            post(|State(app): State<Arc<App>>, body: Bytes| async move { either(remove_device(&app, &body).await) }),
        )
        .fallback(|| async { Reply::error(StatusCode::NOT_FOUND, "Not found.") })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(app);
    if let Err(e) = axum::serve(listener, router).await {
        log::event(json!({ "event": "control_socket_failed", "error": e.to_string() }));
    }
}
