//! The connection to the broker, with this app's files, its name and its updater.

use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use agent_vault_client::Options;
pub use agent_vault_client::{Busy, Command, Link, Notice, Publish, Snapshot, Vault};
use tokio::sync::mpsc::UnboundedSender;

use crate::install;

/// Where the app keeps its key, its broker and its settings.
pub fn dir() -> PathBuf {
    let set = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    let base = set("APPDATA")
        .or_else(|| set("XDG_CONFIG_HOME"))
        .or_else(|| set("HOME").map(|home| home.join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("agent-vault")
}

fn device_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "This computer".into())
}

pub fn start(publish: Publish, auto_update: Arc<AtomicBool>) -> UnboundedSender<Command> {
    agent_vault_client::start(Options {
        dir: dir(),
        build: install::BUILD.to_owned(),
        device_name: device_name(),
        auto_update,
        install: Box::new(|bytes| {
            install::apply_update(bytes)?;
            // The new build runs now and waits for this process to end.
            std::process::exit(0)
        }),
        publish,
        local_broker: None,
    })
}
