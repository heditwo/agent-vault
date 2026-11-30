//! The connection to the broker, with this app's files, its name and its updater.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use agent_vault_client::Options;
pub use agent_vault_client::{Busy, Command, Link, Notice, Publish, Snapshot, Vault};
use tokio::sync::mpsc::UnboundedSender;

use crate::install;

/// Where the app keeps its settings. On Windows they roam with the user's profile.
pub fn dir() -> PathBuf {
    let base = set("APPDATA")
        .or_else(|| set("XDG_CONFIG_HOME"))
        .or_else(|| set("HOME").map(|home| home.join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("agent-vault")
}

/// Where the app keeps the device key and the paired broker. On Windows this is the local
/// profile: a roaming profile copies its files to a file server and to the user's other PCs, and
/// the key approves requests.
pub fn key_dir() -> PathBuf {
    set("LOCALAPPDATA").map(|base| base.join("agent-vault")).unwrap_or_else(dir)
}

fn set(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from)
}

/// Moves the key and the broker that an older version kept with the settings. A file that does
/// not move stays where it is, so the pairing is not lost.
fn move_key(from: &Path, to: &Path) {
    if from == to {
        return;
    }
    for name in ["device.key", "config.json"] {
        let (old, new) = (from.join(name), to.join(name));
        if !old.exists() {
            continue;
        }
        let moved = new.exists()
            || fs::create_dir_all(to)
                .and_then(|()| fs::rename(&old, &new).or_else(|_| fs::copy(&old, &new).map(|_| ())))
                .is_ok();
        if moved {
            let _ = fs::remove_file(&old);
        }
    }
}

fn device_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "This computer".into())
}

pub fn start(publish: Publish, auto_update: Arc<AtomicBool>) -> UnboundedSender<Command> {
    move_key(&dir(), &key_dir());
    agent_vault_client::start(Options {
        dir: key_dir(),
        build: install::BUILD.to_owned(),
        built: install::BUILT,
        device_name: device_name(),
        auto_update,
        install: Box::new(|bytes| {
            install::apply_update(bytes)?;
            // The new build runs now and waits for this process to end.
            std::process::exit(0)
        }),
        publish,
        local_broker: None,
        device_key: None,
    })
}
