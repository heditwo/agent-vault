//! Approvals for `agent-vault-deploy`, which runs as root. It asks on a Unix socket that only
//! root and the broker's user can reach, so the INSTALL prompt goes to the phone and the paired
//! desktops on the same path as an agent's request. When the broker runs as the person, the
//! person's agents can reach the socket too and show an INSTALL prompt. Its approval gives them
//! nothing: only the deploy script, as root, installs.

use std::{fs, io, os::unix::fs::PermissionsExt as _, path::Path, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::UnixListener;

use crate::{
    app::App,
    approvals::{self, Ask},
    files,
    http::MAX_BODY_BYTES,
    log, prompt,
};

/// Longer than a request from an agent: the person may be away from the phone during a build.
const PROMPT_TIME: Duration = Duration::from_secs(840);
const MAX_TITLE: usize = 80;

#[derive(Deserialize)]
struct DeployApproval {
    title: String,
    prompt: String,
}

async fn approve(State(app): State<Arc<App>>, Json(request): Json<DeployApproval>) -> Json<Value> {
    let ask = Ask {
        title: prompt::clean(&request.title, MAX_TITLE),
        prompt: prompt::bounded(&request.prompt),
        style: "shell",
        wait: Some(PROMPT_TIME),
        single_use: true,
        log: json!({ "type": "deploy" }),
    };
    log::event(json!({ "event": "request", "type": "deploy", "prompt": ask.prompt }));
    let status = approvals::decide(&app, &ask).await;
    log::event(json!({ "event": "decision", "type": "deploy", "status": status }));
    Json(json!({ "status": status }))
}

/// The directory of the socket is for the broker's user only, which keeps other users out. The
/// mode of the socket itself is a second barrier.
fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        files::create_private_dir(dir)?;
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Without the socket, `agent-vault-deploy` asks Hark directly, so a failure here goes to the
/// log and the broker continues.
pub async fn serve(app: Arc<App>) {
    let failed = |e: io::Error| log::event(json!({ "event": "deploy_socket_failed", "error": e.to_string() }));
    let listener = match bind(&app.config.deploy_socket) {
        Ok(listener) => listener,
        Err(e) => return failed(e),
    };
    let router =
        Router::new().route("/approve", post(approve)).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state(app);
    if let Err(e) = axum::serve(listener, router).await {
        failed(e);
    }
}
