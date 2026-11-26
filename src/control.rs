//! The control socket: where the person logs in, unlocks and locks the vault with the
//! `agent-vaultd` subcommands (see `cli`). The master password comes only here. It never goes to
//! the HTTP API, which every program on the machine can call.
//!
//! The directory of the socket has mode 0700 and the socket has mode 0600, so other users
//! cannot connect. A program that runs as the same user can connect. What protects the vault
//! from such a program is that it does not know the master password, and the limit on wrong
//! passwords in `vault`.

use std::{fs, io, os::unix::fs::PermissionsExt as _, path::Path, sync::Arc};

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
    http::MAX_BODY_BYTES,
    log,
    reply::Reply,
    vault::{DEFAULT_SERVER, LoginError, TwoFactor, UnlockError},
};

#[derive(Deserialize)]
struct LoginRequest {
    server: Option<String>,
    email: String,
    password: String,
    two_factor_method: Option<String>,
    two_factor_code: Option<String>,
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
    password: String,
}

fn parse<T: DeserializeOwned>(body: &Bytes, usage: &str) -> Result<T, Reply> {
    serde_json::from_slice(body).map_err(|_| Reply::bad_request(usage))
}

fn either(result: Result<Reply, Reply>) -> Reply {
    result.unwrap_or_else(|reply| reply)
}

async fn state(app: &App) -> Reply {
    let (server, email) = app.vault.account().unzip();
    Reply::ok(json!({ "state": app.vault.state().await.as_str(), "server": server, "email": email }))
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
        LoginError::WrongPassword(_) | LoginError::WrongCode | LoginError::WrongApiKey => {
            Reply::error(StatusCode::UNAUTHORIZED, &message)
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
    app.vault.login(&server, &request.email, &request.password, two_factor).await.map_err(login_refused)?;
    app.devices.announce();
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

async fn unlock(app: &Arc<App>, body: &Bytes) -> Result<Reply, Reply> {
    let request: UnlockRequest = parse(body, "Send 'password'.")?;
    app.vault.unlock(&request.password).await.map_err(|error| {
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
    })?;
    app.devices.announce();
    let sync = app.clone();
    tokio::spawn(async move { sync.vault.sync().await });
    Ok(state(app).await)
}

async fn lock(app: &App) -> Reply {
    app.vault.lock().await;
    app.devices.announce();
    state(app).await
}

async fn sync(app: &App) -> Reply {
    match app.vault.try_sync().await {
        Ok(()) => state(app).await,
        Err(message) => Reply::error(StatusCode::BAD_GATEWAY, &message),
    }
}

/// Makes the directory for the socket if it is missing, and replaces a socket that an earlier
/// run left.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        files::create_private_dir(dir)?;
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
            post(|State(app): State<Arc<App>>, body: Bytes| async move { either(login(&app, &body).await) }),
        )
        .route(
            "/register",
            post(|State(app): State<Arc<App>>, body: Bytes| async move { either(register(&app, &body).await) }),
        )
        .route(
            "/unlock",
            post(|State(app): State<Arc<App>>, body: Bytes| async move { either(unlock(&app, &body).await) }),
        )
        .route("/lock", post(|State(app): State<Arc<App>>| async move { lock(&app).await }))
        .route("/sync", post(|State(app): State<Arc<App>>| async move { sync(&app).await }))
        .fallback(|| async { Reply::error(StatusCode::NOT_FOUND, "Not found.") })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(app);
    if let Err(e) = axum::serve(listener, router).await {
        log::event(json!({ "event": "control_socket_failed", "error": e.to_string() }));
    }
}
