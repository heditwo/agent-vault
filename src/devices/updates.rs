//! The desktop build that the broker serves to paired apps. `agent-vault-deploy` writes it,
//! after the person approved it.

use std::{fs, path::Path, sync::Arc, time::Duration};

use serde_json::Value;

use crate::app::App;

const CHECK_EVERY: Duration = Duration::from_secs(2);

fn dir(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("desktop")
}

/// `{commit, sha256, size}` of the served build, or `Null` when there is none.
pub fn info(data_dir: &Path) -> Value {
    fs::read_to_string(dir(data_dir).join("version.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null)
}

pub fn commit(data_dir: &Path) -> Option<String> {
    info(data_dir)["commit"].as_str().map(str::to_owned)
}

pub fn build(data_dir: &Path) -> Option<Vec<u8>> {
    fs::read(dir(data_dir).join("agent-vault.exe")).ok()
}

/// A deploy writes the served build after its approval. This tells the apps' long polls at
/// once, so they do not wait for their next timeout.
pub async fn watch(app: Arc<App>) {
    let path = dir(&app.config.data_dir).join("version.json");
    let stamp = || fs::metadata(&path).and_then(|file| file.modified()).ok();
    let mut last = stamp();
    let mut tick = tokio::time::interval(CHECK_EVERY);
    loop {
        tick.tick().await;
        let now = stamp();
        if now != last {
            last = now;
            app.devices.announce();
        }
    }
}
