//! A record of finished requests for `agent-vault history` and the desktop app. It holds what
//! the prompts showed and who answered, never a secret.

use std::{
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
    sync::Mutex,
    time::SystemTime,
};

use agent_vault_protocol::HistoryEntry;

const KEEP: usize = 1000;
static LOCK: Mutex<()> = Mutex::new(());

pub fn record(data_dir: &Path, title: &str, prompt: &str, status: &str, by: &str) {
    let entry = HistoryEntry {
        time: SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        title: title.to_owned(),
        prompt: prompt.to_owned(),
        status: status.to_owned(),
        by: by.to_owned(),
    };
    let Ok(line) = serde_json::to_string(&entry) else { return };
    let path = data_dir.join("history.jsonl");
    let _guard = LOCK.lock().unwrap();
    let appended = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| writeln!(file, "{line}"));
    if appended.is_err() {
        return;
    }
    if fs::metadata(&path).map(|m| m.len() > 600 * 1024).unwrap_or(false)
        && let Ok(text) = fs::read_to_string(&path)
    {
        let lines: Vec<&str> = text.lines().collect();
        let kept = lines[lines.len().saturating_sub(KEEP)..].join("\n") + "\n";
        let temporary = path.with_extension("jsonl.tmp");
        if fs::write(&temporary, kept).is_ok() {
            let _ = fs::rename(temporary, &path);
        }
    }
}

/// The newest `limit` entries first.
pub fn read(data_dir: &Path, limit: usize) -> Vec<HistoryEntry> {
    let Ok(text) = fs::read_to_string(data_dir.join("history.jsonl")) else { return Vec::new() };
    text.lines().rev().filter_map(|line| serde_json::from_str(line).ok()).take(limit).collect()
}
