//! A record of finished requests for `agent-vault history` and the desktop app. It holds what
//! the prompts showed and who answered, never a secret.

use std::{
    fs,
    path::PathBuf,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use agent_vault_protocol::HistoryEntry;

use crate::{files, prompt::Shown};

const KEEP: usize = 1000;
const ROTATE_ABOVE_BYTES: u64 = 600 * 1024;

pub struct History {
    path: PathBuf,
    write: Mutex<()>,
}

impl History {
    pub fn new(path: PathBuf) -> Self {
        History { path, write: Mutex::new(()) }
    }

    /// `by` is who answered: `phone`, a paired device's name, `earlier approval`, or empty.
    pub fn record(&self, title: &str, shown: &Shown, status: &str, by: &str) {
        let entry = HistoryEntry {
            time: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            title: title.to_owned(),
            prompt: shown.line.clone(),
            status: status.to_owned(),
            by: by.to_owned(),
            parts: Some(shown.parts.clone()),
        };
        let Ok(line) = serde_json::to_string(&entry) else {
            return;
        };
        let _guard = self.write.lock().unwrap();
        if files::append_private(&self.path, &line).is_err() {
            return;
        }
        if fs::metadata(&self.path).is_ok_and(|file| file.len() > ROTATE_ABOVE_BYTES)
            && let Ok(text) = fs::read_to_string(&self.path)
        {
            let lines: Vec<&str> = text.lines().collect();
            let kept = lines[lines.len().saturating_sub(KEEP)..].join("\n") + "\n";
            let _ = files::replace_private(&self.path, kept.as_bytes());
        }
    }

    /// The newest `limit` entries first.
    pub fn newest(&self, limit: usize) -> Vec<HistoryEntry> {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        text.lines().rev().filter_map(|line| serde_json::from_str(line).ok()).take(limit).collect()
    }
}
