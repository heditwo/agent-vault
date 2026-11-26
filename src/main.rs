//! `agent-vaultd`: a broker between AI agents and a Bitwarden vault. An agent asks for a secret,
//! the person approves or denies on the phone or a paired desktop, and only then does the
//! broker give the secret.
//!
//! | Module | Contents |
//! | --- | --- |
//! | `http`, `mcp`, `deploy` | The ways in for programs: the HTTP API, the MCP tools, the root-only deploy socket. |
//! | `secrets`, `writes` | The requests: read an item, change a password or save a new login. |
//! | `approvals`, `prompt` | Who may get what, and the text the person decides from. |
//! | `vault`, `hark`, `devices` | The outside: the Bitwarden vault, the phone, the paired desktops. |
//! | `control`, `cli`, `pairing` | The person's way in: the control socket, the subcommands that use it, and the pairing of devices. |
//! | `history`, `log`, `files`, `site`, `reply`, `config`, `app` | Shared parts. |

mod app;
mod approvals;
mod cli;
mod config;
mod control;
mod deploy;
mod devices;
mod files;
mod hark;
mod history;
mod http;
mod log;
mod mcp;
mod pairing;
mod prompt;
mod reply;
mod secrets;
mod site;
mod vault;
mod writes;

use std::{fmt::Display, sync::Arc, time::Duration};

use serde_json::json;
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

use crate::{app::App, config::Config};

/// How long the paired apps get to see that the broker stops, so they reconnect at once.
const DEVICE_SHUTDOWN: Duration = Duration::from_secs(3);

fn fail(message: impl Display) -> ! {
    eprintln!("{message}");
    std::process::exit(1)
}

async fn stop_signal() {
    let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

fn main() {
    // The broker holds the vault keys and decrypted items in memory. Without this, any other
    // process of the same user could read them through /proc/PID/mem, ptrace or a core dump.
    // SAFETY: PR_SET_DUMPABLE takes one integer argument and changes only this process.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    broker();
}

// One thread: the work is waiting for a person. See README.md, "Performance".
#[tokio::main(flavor = "current_thread")]
async fn broker() {
    let config = Config::from_env().unwrap_or_else(|e| fail(e));
    files::create_private_dir(&config.data_dir)
        .and_then(|()| files::make_private_dir(&config.data_dir))
        .unwrap_or_else(|e| fail(format!("Cannot use {}: {e}", config.data_dir.display())));
    let hark_token = std::fs::read_to_string(&config.hark_token_file)
        .ok()
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty());
    if hark_token.is_none() {
        log::event(json!({
            "event": "no_hark_token",
            "file": config.hark_token_file.display().to_string(),
            "hint": "Only paired devices can approve. Run 'agent-vault hark-token', then restart the broker.",
        }));
    }
    let app =
        Arc::new(App::new(config, hark_token).unwrap_or_else(|e| fail(format!("Cannot start device approvals: {e}"))));
    let paired = pairing::names(&app.config.data_dir);
    log::event(json!({ "event": "paired_devices", "count": paired.len(), "names": paired }));

    match app.writes.prepare() {
        Ok(0) => {}
        Ok(kept) => log::event(json!({ "event": "kept_changes", "count": kept, "hint": "Run 'agent-vault pending'." })),
        Err(e) => fail(format!("Cannot use {}: {e}", app.config.pending_dir.display())),
    }
    let control = control::bind(&app.config.control_socket)
        .unwrap_or_else(|e| fail(format!("Cannot listen on {}: {e}", app.config.control_socket.display())));
    let devices = devices::serve(app.clone()).await;
    tokio::spawn(writes::after_start(app.clone()));
    tokio::spawn(writes::expire_loop(app.clone()));
    tokio::spawn(deploy::serve(app.clone()));
    tokio::spawn(control::serve(app.clone(), control));
    tokio::spawn(vault::sync_loop(app.clone()));
    tokio::spawn(vault::announce_changes(app.clone()));
    let token_watch = app.clone();
    tokio::spawn(async move { token_watch.hark.watch_token().await });

    let stop = CancellationToken::new();
    let router = http::router(app.clone(), &stop);
    let port = app.config.port;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap_or_else(|e| fail(format!("Cannot listen on 127.0.0.1:{port}: {e}")));
    log::event(json!({ "event": "listening", "port": port, "grant_seconds": app.config.grant.as_secs() }));
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            stop_signal().await;
            stop.cancel();
            if let Some(devices) = devices {
                let _ = tokio::time::timeout(DEVICE_SHUTDOWN, devices.shutdown()).await;
            }
        })
        .await
        .expect("server");
}
