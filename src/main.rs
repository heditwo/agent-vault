//! `agent-vaultd`: a broker between AI agents and a Bitwarden vault. An agent asks for a secret,
//! the person approves or denies on a paired iPhone or desktop, and only then does the
//! broker give the secret.
//!
//! | Module | Contents |
//! | --- | --- |
//! | `http`, `mcp` | The way in for agents: the MCP tools at `/mcp`, the only route of the HTTP server. |
//! | `secrets`, `writes` | The requests: fill or read an item, change a password or save a new login. |
//! | `fill`, `browse` | The fill of vault values into the agent's browser tab, through the broker's own browse client. |
//! | `approvals`, `prompt` | Who may get what, and the text the person decides from. |
//! | `vault`, `devices`, `push`, `github` | The outside: the Bitwarden vault, the paired devices, the iPhone's pushes, the desktop builds on GitHub. |
//! | `control`, `cli` | The person's way in: the control socket and the subcommands that use it. |
//! | `history`, `log`, `files`, `site`, `reply`, `config`, `app` | Shared parts. |

mod app;
mod approvals;
mod browse;
mod cli;
mod codes;
mod config;
mod control;
mod devices;
mod files;
mod fill;
mod github;
mod history;
mod http;
mod log;
mod mcp;
mod prompt;
mod push;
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

/// True when the command keeps the master password, an API key or the GitHub token in its
/// memory. Such a command stops without the prctl guard, as the broker does.
fn command_holds_secret(args: &[String]) -> bool {
    let Some((command, rest)) = args.split_first() else { return false };
    match command.as_str() {
        "login" | "register" | "setup" | "unlock" | "github-token" => true,
        "pending" => rest.first().is_some_and(|option| option.as_str() == "show"),
        "device" => rest.first().is_some_and(|option| option.as_str() == "add"),
        _ => false,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The broker holds the vault keys and decrypted items in memory. Without this, any other
    // process of the same user could read them through /proc/PID/mem, ptrace or a core dump.
    // SAFETY: PR_SET_DUMPABLE takes one integer argument and changes only this process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        let message = format!(
            "Cannot stop other programs from reading the process's memory: prctl(PR_SET_DUMPABLE, 0) failed: {}",
            std::io::Error::last_os_error()
        );
        if args.is_empty() || command_holds_secret(&args) {
            fail(message);
        }
        // The command holds no secret. Its work goes on, with one warning line.
        eprintln!("Warning: {message}");
    }
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    broker();
}

// One thread: the work is waiting for a person. See docs/development.md, "Performance".
#[tokio::main(flavor = "current_thread")]
async fn broker() {
    let config = Config::from_env().unwrap_or_else(|e| fail(e));
    files::create_private_dir(&config.data_dir)
        .and_then(|()| files::make_private_dir(&config.data_dir))
        .unwrap_or_else(|e| fail(format!("Cannot use {}: {e}", config.data_dir.display())));
    // The port first: it is free only when no other broker runs with these settings. A broker
    // that cannot start must change nothing that the running broker uses.
    let port = config.port;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap_or_else(|e| fail(format!("Cannot listen on 127.0.0.1:{port}: {e}")));
    let app = Arc::new(App::new(config).unwrap_or_else(|e| fail(format!("Cannot start device approvals: {e}"))));
    if !app.github.has_token() {
        log::event(json!({
            "event": "no_github_token",
            "file": app.config.github_token_file.display().to_string(),
            "hint": "The broker gets no new desktop builds. Run 'agent-vault github-token'.",
        }));
    }
    let paired: Vec<String> = app.devices.paired().into_iter().map(|device| device.name).collect();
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
    tokio::spawn(control::serve(app.clone(), control));
    tokio::spawn(vault::sync_loop(app.clone()));
    tokio::spawn(vault::announce_changes(app.clone()));
    tokio::spawn(github::check_loop(app.clone()));

    let stop = CancellationToken::new();
    let router = http::router(app.clone(), &stop);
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
