//! Settings from the environment. Each one has a default that fits the installed service.

use std::{env, path::PathBuf, str::FromStr, time::Duration};

pub struct Config {
    pub port: u16,
    /// How long an approval for a login or an identity lasts.
    pub grant: Duration,
    /// How long a prompt waits for the person.
    pub prompt: Duration,
    /// How long one HTTP request waits before it answers 202.
    pub wait: Duration,
    /// How long a password change waits for confirm or cancel.
    pub write_timeout: Duration,
    pub hark_api: String,
    pub hark_token_file: PathBuf,
    pub data_dir: PathBuf,
    pub pending_dir: PathBuf,
    pub deploy_socket: PathBuf,
    /// Where the person logs in and unlocks. See `control`.
    pub control_socket: PathBuf,
}

impl Config {
    pub fn from_env() -> Self {
        let data_dir = path("AGENT_VAULT_DATA_DIR", "/var/lib/agent-vault");
        let control_socket = match env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty()) {
            Some(runtime) => PathBuf::from(runtime).join("agent-vault/control.sock"),
            None => data_dir.join("control.sock"),
        };
        Self {
            port: setting("AGENT_VAULT_PORT", 8787),
            grant: seconds("AGENT_VAULT_GRANT_SECONDS", 900),
            prompt: seconds("AGENT_VAULT_PROMPT_SECONDS", 180),
            wait: seconds("AGENT_VAULT_WAIT_SECONDS", 45),
            write_timeout: seconds("AGENT_VAULT_WRITE_SECONDS", 1800),
            hark_api: setting("AGENT_VAULT_HARK_API", "https://hark.fyi/api/agent".to_owned()),
            hark_token_file: path("AGENT_VAULT_HARK_TOKEN_FILE", "/etc/agent-vault/hark-token"),
            data_dir,
            pending_dir: path("AGENT_VAULT_STATE_DIR", "/var/lib/agent-vault/pending"),
            deploy_socket: path("AGENT_VAULT_DEPLOY_SOCKET", "/run/agent-vault/deploy.sock"),
            control_socket: setting("AGENT_VAULT_CONTROL_SOCKET", control_socket),
        }
    }
}

fn setting<T: FromStr>(name: &str, default: T) -> T {
    env::var(name).ok().and_then(|value| value.parse().ok()).unwrap_or(default)
}

fn seconds(name: &str, default: u64) -> Duration {
    Duration::from_secs(setting(name, default))
}

fn path(name: &str, default: &str) -> PathBuf {
    PathBuf::from(setting(name, default.to_owned()))
}
