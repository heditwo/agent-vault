//! The desktop build that the broker serves to paired apps: `desktop/agent-vault.exe` and
//! `desktop/version.json` in the data directory. `github` writes them.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use crate::files;

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("desktop")
}

/// `{commit, sha256, size, time}` of the served build, or `Null` when there is none. `time` is
/// the commit time from the release tag, in Unix seconds. A build that an older broker stored
/// has no `time`.
pub fn info(data_dir: &Path) -> Value {
    fs::read_to_string(dir(data_dir).join("version.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null)
}

pub fn commit(data_dir: &Path) -> Option<String> {
    info(data_dir)["commit"].as_str().map(str::to_owned)
}

pub fn time(data_dir: &Path) -> Option<u64> {
    info(data_dir)["time"].as_u64()
}

pub fn build(data_dir: &Path) -> Option<Vec<u8>> {
    fs::read(dir(data_dir).join("agent-vault.exe")).ok()
}

/// Replaces the served build. Each file changes in one step, and `version.json` last: an app
/// that reads the new `version.json` then also gets the new build, and its hash check passes.
pub fn store(data_dir: &Path, commit: &str, time: u64, sha256: &str, build: &[u8]) -> io::Result<()> {
    let dir = dir(data_dir);
    files::create_private_dir(&dir)?;
    files::replace_private(&dir.join("agent-vault.exe"), build)?;
    let version = json!({ "commit": commit, "sha256": sha256, "size": build.len(), "time": time });
    files::replace_private(&dir.join("version.json"), version.to_string().as_bytes())
}
