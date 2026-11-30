//! The HTTP API on 127.0.0.1, with the MCP server at `/mcp`. Every route refuses requests from
//! web pages.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::transport::streamable_http_server::{
    SessionId, SessionManager, StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::{app::App, approvals::Caller, codes, log, mcp::VaultMcp, reply::Reply, secrets, vault::VaultState, writes};

pub const MAX_BODY_BYTES: usize = 4096;
/// Each open MCP session holds memory until it is idle for 5 minutes. A real client keeps one
/// session for each connection, so a few are enough.
const MAX_MCP_SESSIONS: usize = 32;
const MCP_SESSION_HEADER: &str = "mcp-session-id";

fn parse<T: DeserializeOwned>(body: &Bytes, usage: &str) -> Result<T, Reply> {
    serde_json::from_slice(body).map_err(|_| Reply::bad_request(usage))
}

fn either(result: Result<Reply, Reply>) -> Reply {
    result.unwrap_or_else(|reply| reply)
}

async fn secret(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    const USAGE: &str = "Send a JSON body of at most 4 KiB. 'type' is login, card, or identity.";
    match parse(&body, USAGE) {
        Ok(request) => either(secrets::release(&app, &Caller::http(), request).await),
        Err(reply) => reply,
    }
}

const WRITE_USAGE: &str = "Send a JSON body of at most 4 KiB.";
const WRITE_ID_USAGE: &str = "Send 'write_id'.";

async fn change(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    match parse(&body, WRITE_USAGE) {
        Ok(request) => either(writes::change(&app, &Caller::http(), request).await),
        Err(reply) => reply,
    }
}

async fn create(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    match parse(&body, WRITE_USAGE) {
        Ok(request) => either(writes::create(&app, &Caller::http(), request).await),
        Err(reply) => reply,
    }
}

async fn set_totp(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    match parse(&body, WRITE_USAGE) {
        Ok(request) => either(writes::set_totp(&app, &Caller::http(), request).await),
        Err(reply) => reply,
    }
}

async fn code(body: Bytes) -> Reply {
    match parse(&body, "Send 'secret'.") {
        Ok(request) => either(codes::generate(request)),
        Err(reply) => reply,
    }
}

async fn confirm(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    match parse(&body, WRITE_ID_USAGE) {
        Ok(write) => either(writes::confirm(&app, &Caller::http(), write).await),
        Err(reply) => reply,
    }
}

async fn cancel(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    match parse(&body, WRITE_ID_USAGE) {
        Ok(write) => either(writes::cancel(&app, &Caller::http(), write).await),
        Err(reply) => reply,
    }
}

pub async fn status(app: &App) -> Reply {
    let state = app.vault.state().await;
    Reply::ok(json!({
        "ok": true,
        "unlocked": state == VaultState::Unlocked,
        "state": state.as_str(),
    }))
}

pub fn revoke_all(app: &App) -> Reply {
    app.approvals.revoke_all();
    log::event(json!({ "event": "revoke_all" }));
    Reply::ok(json!({ "ok": true }))
}

/// A web page cannot set `Host`, and a browser always sends `Origin` on a cross-site POST. This
/// stops a page that the person visits, and a DNS name that points to 127.0.0.1, from using the
/// broker.
async fn local_programs_only(State(allowed_hosts): State<Arc<[String; 2]>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let local_host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| allowed_hosts.iter().any(|allowed| allowed == value));
    if !local_host || headers.contains_key(header::ORIGIN) {
        return Reply::error(StatusCode::FORBIDDEN, "Requests from web pages are not accepted.").into_response();
    }
    next.run(request).await
}

/// The open MCP sessions and when a request last used each one.
struct McpSessions {
    manager: Arc<LocalSessionManager>,
    used: Mutex<HashMap<SessionId, Instant>>,
}

impl McpSessions {
    async fn is_open(&self, id: &SessionId) -> bool {
        self.manager.sessions.read().await.contains_key(id)
    }

    /// Closes the sessions that were used least recently, so that a new one fits in the limit.
    /// rmcp's own idle time (5 minutes) must stay longer than a tool call that waits for the
    /// person, so it cannot be the limit.
    async fn make_room(&self) {
        let open: Vec<SessionId> = self.manager.sessions.read().await.keys().cloned().collect();
        let Some(excess) = (open.len() + 1).checked_sub(MAX_MCP_SESSIONS).filter(|excess| *excess > 0) else {
            return;
        };
        let oldest: Vec<SessionId> = {
            let mut used = self.used.lock().unwrap();
            used.retain(|id, _| open.contains(id));
            let mut by_use: Vec<(Option<Instant>, SessionId)> =
                open.into_iter().map(|id| (used.get(&id).copied(), id)).collect();
            by_use.sort();
            by_use.into_iter().take(excess).map(|(_, id)| id).collect()
        };
        for id in oldest {
            let _ = self.manager.close_session(&id).await;
            self.used.lock().unwrap().remove(&id);
            log::event(json!({ "event": "mcp_session_closed", "why": "too many sessions" }));
        }
    }
}

async fn limit_mcp_sessions(State(sessions): State<Arc<McpSessions>>, request: Request, next: Next) -> Response {
    let session = request.headers().get(MCP_SESSION_HEADER).and_then(|value| value.to_str().ok()).map(SessionId::from);
    match session {
        Some(id) if sessions.is_open(&id).await => {
            sessions.used.lock().unwrap().insert(id, Instant::now());
        }
        Some(_) => {}
        None if request.method() == Method::POST => sessions.make_room().await,
        None => {}
    }
    let response = next.run(request).await;
    if let Some(id) = response.headers().get(MCP_SESSION_HEADER).and_then(|value| value.to_str().ok()) {
        sessions.used.lock().unwrap().insert(SessionId::from(id), Instant::now());
    }
    response
}

/// `stop` ends the MCP sessions when the broker shuts down.
pub fn router(app: Arc<App>, stop: &CancellationToken) -> Router {
    let port = app.config.port;
    let allowed_hosts = Arc::new([format!("127.0.0.1:{port}"), format!("localhost:{port}")]);
    let mcp_app = app.clone();
    let manager = Arc::new(LocalSessionManager::default());
    let mcp = StreamableHttpService::new(
        move || Ok(VaultMcp::new(mcp_app.clone())),
        manager.clone(),
        StreamableHttpServerConfig::default()
            .with_max_request_body_bytes(MAX_BODY_BYTES * 4)
            .with_cancellation_token(stop.child_token()),
    );
    let sessions = Arc::new(McpSessions { manager, used: Mutex::default() });
    let mcp = Router::new().fallback_service(mcp).layer(middleware::from_fn_with_state(sessions, limit_mcp_sessions));
    Router::new()
        .nest_service("/mcp", mcp)
        .route("/health", get(|State(app): State<Arc<App>>| async move { status(&app).await }))
        .route("/revoke", post(|State(app): State<Arc<App>>| async move { revoke_all(&app) }))
        .route("/secret", post(secret))
        .route("/change", post(change))
        .route("/create", post(create))
        .route("/totp", post(set_totp))
        .route("/code", post(code))
        .route("/confirm", post(confirm))
        .route("/cancel", post(cancel))
        .fallback(|| async { Reply::error(StatusCode::NOT_FOUND, "Not found.") })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(allowed_hosts, local_programs_only))
        .with_state(app)
}
