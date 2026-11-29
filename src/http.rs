//! The HTTP API on 127.0.0.1, with the MCP server at `/mcp`. Every route refuses requests from
//! web pages.

use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::{app::App, approvals::Caller, codes, log, mcp::VaultMcp, reply::Reply, secrets, vault::VaultState, writes};

pub const MAX_BODY_BYTES: usize = 4096;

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

/// `stop` ends the MCP sessions when the broker shuts down.
pub fn router(app: Arc<App>, stop: &CancellationToken) -> Router {
    let port = app.config.port;
    let allowed_hosts = Arc::new([format!("127.0.0.1:{port}"), format!("localhost:{port}")]);
    let mcp_app = app.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(VaultMcp::new(mcp_app.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_max_request_body_bytes(MAX_BODY_BYTES * 4)
            .with_cancellation_token(stop.child_token()),
    );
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
