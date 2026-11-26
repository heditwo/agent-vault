//! Settings from the environment. Each one has a default that fits a broker that runs as the
//! person, as a systemd user service. Each `AGENT_VAULT_*` variable replaces its default, and
//! an install with a separate system user sets them. An empty variable counts as unset.
//!
//! | Setting | Variable | Default |
//! | --- | --- | --- |
//! | Data directory | `AGENT_VAULT_DATA_DIR` | `$XDG_STATE_HOME/agent-vault`, else `~/.local/state/agent-vault` |
//! | Pending changes | `AGENT_VAULT_STATE_DIR` | `<data>/pending` |
//! | Hark token | `AGENT_VAULT_HARK_TOKEN_FILE` | `$XDG_CONFIG_HOME/agent-vault/hark-token`, else `~/.config/agent-vault/hark-token` |
//! | Control socket | `AGENT_VAULT_CONTROL_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/control.sock`, else `<data>/control.sock` |
//! | Deploy socket | `AGENT_VAULT_DEPLOY_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/deploy.sock`, else `<data>/deploy.sock` |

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

const NO_HOME: &str = "Cannot find the home directory: HOME is not set. Set HOME, or set AGENT_VAULT_DATA_DIR and AGENT_VAULT_HARK_TOKEN_FILE.";

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(|name| env::var(name).ok())
    }

    /// `var` gives the value of an environment variable.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let var = |name: &str| var(name).filter(|value| !value.is_empty());
        // The XDG rules say to ignore a relative path in these variables.
        let base = |name: &str| var(name).map(PathBuf::from).filter(|path| path.is_absolute());
        let home = || base("HOME").ok_or(NO_HOME);
        let path = |name: &str, default: &dyn Fn() -> Result<PathBuf, &'static str>| match var(name) {
            Some(value) => Ok(PathBuf::from(value)),
            None => default(),
        };
        let seconds = |name: &str, default| Duration::from_secs(parsed(var(name)).unwrap_or(default));

        let data_dir = path("AGENT_VAULT_DATA_DIR", &|| match base("XDG_STATE_HOME") {
            Some(state) => Ok(state.join("agent-vault")),
            None => Ok(home()?.join(".local/state/agent-vault")),
        })?;
        let runtime = |file: &str| match base("XDG_RUNTIME_DIR") {
            Some(runtime) => Ok(runtime.join("agent-vault").join(file)),
            None => Ok(data_dir.join(file)),
        };
        Ok(Self {
            port: parsed(var("AGENT_VAULT_PORT")).unwrap_or(8787),
            grant: seconds("AGENT_VAULT_GRANT_SECONDS", 900),
            prompt: seconds("AGENT_VAULT_PROMPT_SECONDS", 180),
            wait: seconds("AGENT_VAULT_WAIT_SECONDS", 45),
            write_timeout: seconds("AGENT_VAULT_WRITE_SECONDS", 1800),
            hark_api: var("AGENT_VAULT_HARK_API").unwrap_or_else(|| "https://hark.fyi/api/agent".to_owned()),
            hark_token_file: path("AGENT_VAULT_HARK_TOKEN_FILE", &|| match base("XDG_CONFIG_HOME") {
                Some(config) => Ok(config.join("agent-vault/hark-token")),
                None => Ok(home()?.join(".config/agent-vault/hark-token")),
            })?,
            pending_dir: path("AGENT_VAULT_STATE_DIR", &|| Ok(data_dir.join("pending")))?,
            deploy_socket: path("AGENT_VAULT_DEPLOY_SOCKET", &|| runtime("deploy.sock"))?,
            control_socket: path("AGENT_VAULT_CONTROL_SOCKET", &|| runtime("control.sock"))?,
            data_dir,
        })
    }
}

fn parsed<T: FromStr>(value: Option<String>) -> Option<T> {
    value.and_then(|value| value.parse().ok())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Config;

    fn config(vars: &[(&str, &str)]) -> Result<Config, String> {
        Config::from_vars(|name| vars.iter().find(|(key, _)| *key == name).map(|(_, value)| (*value).to_owned()))
    }

    #[test]
    fn the_defaults_are_in_the_persons_own_directories() {
        let config = config(&[("HOME", "/home/me")]).unwrap();
        assert_eq!(config.data_dir, Path::new("/home/me/.local/state/agent-vault"));
        assert_eq!(config.pending_dir, Path::new("/home/me/.local/state/agent-vault/pending"));
        assert_eq!(config.hark_token_file, Path::new("/home/me/.config/agent-vault/hark-token"));
        assert_eq!(config.control_socket, Path::new("/home/me/.local/state/agent-vault/control.sock"));
        assert_eq!(config.deploy_socket, Path::new("/home/me/.local/state/agent-vault/deploy.sock"));
        assert_eq!(config.port, 8787);
    }

    #[test]
    fn the_xdg_directories_come_before_the_home_directory() {
        let config = config(&[
            ("HOME", "/home/me"),
            ("XDG_STATE_HOME", "/state"),
            ("XDG_CONFIG_HOME", "/config"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ])
        .unwrap();
        assert_eq!(config.data_dir, Path::new("/state/agent-vault"));
        assert_eq!(config.pending_dir, Path::new("/state/agent-vault/pending"));
        assert_eq!(config.hark_token_file, Path::new("/config/agent-vault/hark-token"));
        assert_eq!(config.control_socket, Path::new("/run/user/1000/agent-vault/control.sock"));
        assert_eq!(config.deploy_socket, Path::new("/run/user/1000/agent-vault/deploy.sock"));
    }

    #[test]
    fn empty_and_relative_xdg_values_count_as_unset() {
        let config = config(&[
            ("HOME", "/home/me"),
            ("XDG_STATE_HOME", ""),
            ("XDG_CONFIG_HOME", "rel"),
            ("AGENT_VAULT_PORT", ""),
        ])
        .unwrap();
        assert_eq!(config.data_dir, Path::new("/home/me/.local/state/agent-vault"));
        assert_eq!(config.hark_token_file, Path::new("/home/me/.config/agent-vault/hark-token"));
        assert_eq!(config.port, 8787);
    }

    #[test]
    fn the_other_paths_follow_an_overridden_data_directory() {
        let config = config(&[("HOME", "/home/me"), ("AGENT_VAULT_DATA_DIR", "/var/lib/agent-vault")]).unwrap();
        assert_eq!(config.pending_dir, Path::new("/var/lib/agent-vault/pending"));
        assert_eq!(config.control_socket, Path::new("/var/lib/agent-vault/control.sock"));
        assert_eq!(config.deploy_socket, Path::new("/var/lib/agent-vault/deploy.sock"));
    }

    #[test]
    fn each_variable_replaces_its_default() {
        let config = config(&[
            ("AGENT_VAULT_DATA_DIR", "/var/lib/agent-vault"),
            ("AGENT_VAULT_STATE_DIR", "/var/lib/agent-vault/changes"),
            ("AGENT_VAULT_HARK_TOKEN_FILE", "/etc/agent-vault/hark-token"),
            ("AGENT_VAULT_CONTROL_SOCKET", "/run/agent-vault/control.sock"),
            ("AGENT_VAULT_DEPLOY_SOCKET", "/run/agent-vault/deploy.sock"),
            ("AGENT_VAULT_PORT", "9000"),
        ])
        .unwrap();
        assert_eq!(config.pending_dir, Path::new("/var/lib/agent-vault/changes"));
        assert_eq!(config.hark_token_file, Path::new("/etc/agent-vault/hark-token"));
        assert_eq!(config.control_socket, Path::new("/run/agent-vault/control.sock"));
        assert_eq!(config.deploy_socket, Path::new("/run/agent-vault/deploy.sock"));
        assert_eq!(config.port, 9000);
    }

    #[test]
    fn without_a_home_directory_the_broker_does_not_use_a_relative_path() {
        let error = config(&[("XDG_STATE_HOME", "/state")]).err().expect("no token file without HOME");
        assert!(error.starts_with("Cannot find the home directory"), "{error}");
        assert!(config(&[("HOME", "relative")]).is_err());
        assert!(config(&[]).is_err());
    }
}
