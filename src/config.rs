//! Settings from the environment. Each one has a default that fits a broker that runs as the
//! person, as a systemd user service. Each `AGENT_VAULT_*` variable replaces its default. An
//! empty variable counts as unset.
//!
//! | Setting | Variable | Default |
//! | --- | --- | --- |
//! | Data directory | `AGENT_VAULT_DATA_DIR` | `$XDG_STATE_HOME/agent-vault`, else `~/.local/state/agent-vault` |
//! | Pending changes | `AGENT_VAULT_STATE_DIR` | `<data>/pending` |
//! | Control socket | `AGENT_VAULT_CONTROL_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/control.sock`, else `<data>/control.sock`. The socket has mode 0600; its directory gets 0700 only when it is the broker's own, `agent-vault` (a missing directory gets 0700; an existing one with another name keeps its mode). |
//! | GitHub token | `AGENT_VAULT_GITHUB_TOKEN_FILE` | `$XDG_CONFIG_HOME/agent-vault/github-token`, else `~/.config/agent-vault/github-token` |
//! | GitHub repository | `AGENT_VAULT_GITHUB_REPO` | `heditwo/agent-vault` |
//! | GitHub API | `AGENT_VAULT_GITHUB_API` | `https://api.github.com` |
//! | Push relay | `AGENT_VAULT_RELAY` | The relay of the published iPhone app. `off` sends no pushes. |
//! | browse program | `AGENT_VAULT_BROWSE` | The first `browse` in `PATH`, else `~/.local/bin/browse` |
//!
//! The GitHub API gets the GitHub token and the relay gets the push tokens, so both must be
//! `https://`. `http://` is accepted only for this machine, for a stand-in.
//!
//! # What the files give to a program that runs as you
//!
//! When the broker runs as you, every program that runs as you can read and change its files,
//! connect to its sockets, and stop and start it (`systemctl --user restart`). AI agents are
//! such programs. The broker cannot keep its own user out. Two things still hold:
//!
//! - The vault keys and the decrypted items exist only in the broker's memory. The broker turns
//!   off `PR_SET_DUMPABLE`, so other processes of the same user cannot read that memory through
//!   `/proc/PID/mem`, `ptrace` or a core dump. A secret leaves the broker only through a request
//!   that a person approved.
//! - No file, and no set of files, is enough to read the vault without the master password.
//!   But `session.json` lets a program guess the master password offline, as fast as its
//!   hardware allows. Only the key derivation slows it. A strong master password is what keeps
//!   the vault closed.
//!
//! | File | Read gives | Change gives |
//! | --- | --- | --- |
//! | `devices.json` | The names and keys of the paired devices, and each phone's push tokens and push key. With them a program can send pushes to the phone through the relay, but the phone shows only messages that the broker's iroh key signed. | The broker reads the file again on each request. A program that adds its own iroh key can approve its own requests, see the open requests and the history, lock the vault, and send unlock attempts. An empty file is an empty list. A pairing, a push change and a passkey update stop with an error on a damaged file, and the file stays as it is; a logout moves it to `devices.json.damaged`. |
//! | `device-enroll` | The token of an open pairing ticket. With the broker's public iroh key, which is not secret (the log has it), a program can pair a device of its own in the 10 minutes, and then has all that `devices.json` gives. | The same: a program that writes a ticket pairs its own device. The broker deletes the file when it pairs a device, replaces a ticket that it cannot delete with an empty file, and a logout removes it. |
//! | `iroh.key` | The broker's iroh secret key. A program can run an endpoint with the broker's identity. A paired app that connects to it shows false requests, sends its answers there, sends the master password that the person types into its unlock card, and installs the build that it gets. It can also sign push messages, which the paired phones then show as requests or notices from the broker. | The same at the next start, with a key that the program chose. Each paired app must pair again with the real broker. |
//! | `desktop/agent-vault.exe`, `desktop/version.json` | Nothing secret. | The build that the paired apps download and run. The apps check only the size and the SHA-256 that `version.json` gives, and install a build only when its `time` is later than their own build, so a program that writes both files with a later `time` runs its code on each paired PC. The broker replaces both files only when the newest GitHub release has a later commit time than `version.json`, so a `time` far in the future also stops the updates from GitHub. |
//! | `session.json` | The refresh token: a program can get the encrypted vault from the server, and change or delete items, but not decrypt them. The vault key, encrypted with a key from the master password, and the KDF settings: enough to guess the master password offline. | A wrong refresh token stops the sync: the broker says "Run 'agent-vault login' again" and continues with its copy of the items. |
//! | `device-id` | The name of this broker for the Bitwarden server. Not a secret. | The server sees a new device at the next login, and Bitwarden's cloud then asks for the API key again. |
//! | `account.json` | The server, the email address, the device ID. | The next sync sends the refresh token to the server in this file. An `agent-vault login` without a URL sends the master password hash there (not the master password). A wrong email address makes the unlock fail. A login for another account is refused while this file exists: the same account is the same email, without case, and the same server (the same scheme, host, port and path, and a final `/` does not count). |
//! | `vault-cache.json` | The encrypted items. Names, usernames, URLs, passwords and notes are encrypted. Item IDs, types, organization IDs, URI match types and the re-prompt flag are not. | The broker reads this file at start, and a sync replaces it. Each value is encrypted alone, so a program can move encrypted values from one item to another: a prompt can then show "GitHub" and release the password of another item that has no key of its own. A program can also remove items, or clear the re-prompt flag (see below). It cannot make new values: that needs the vault key, and the broker refuses a type 2 value without its MAC. |
//! | `pending/*.json` | The site, item name, username, status and time of each password change that was not saved. The passwords and notes are encrypted with the vault key. | A program can delete a change, and with it the only copy of a new password. |
//! | `history.jsonl` | The prompts of the finished requests: sites, item names, reasons, who answered. Never a secret. | A false history, for the person and for the paired apps. |
//! | `github-token` (in the config directory) | A program can read the private repository: the code, its history, and the releases. The token needs only Contents: Read-only for one repository. | The broker reads the file at each check. A token that cannot read the releases stops the updates, with one log line for each check. The repository is a setting, not in the file, so the file alone cannot send the broker to other builds. |
//! | `control.sock` | — | A program can see the state, the account, whether the server refused the login, whether a GitHub token is saved, the fingerprint and the paired device names; lock, sync, remove the approvals, get the newest desktop build, list and delete pending changes, remove devices, and log out, which waits for a save that runs, removes each paired device and the pairing ticket (also when a later step fails), moves a damaged `devices.json` aside, and names the server that the account had. It can also try master passwords and pair a device; `pending show` and `device add` need the master password in the request. After five wrong passwords it must wait, but a restart of the broker clears that count. A login for another account is refused: run `agent-vault logout` first. |
//! | The HTTP port (`/mcp`) | — | Any local program can ask for a fill. A person approves each one. |
//!
//! The desktop build comes to the paired PCs without a person's approval. Each app installs what
//! the broker serves when it matches the hash that the same broker gives. The broker serves what
//! the newest release of the repository holds when it matches the release's own `.sha256` and
//! its commit time is later than the served build's. The release holds what CI built from
//! `main`. So a commit on `main` reaches each paired PC.
//!
//! An item with "master password re-prompt" is never released, changed, or used for a one-time
//! code. The flag is not encrypted: a program that can write `vault-cache.json`, or change the
//! item on the server with the refresh token, can clear it. So this protects such an item only
//! from programs that cannot write the broker's files.
//!
//! Outside the broker's files: the `agent-vaultd` binary, the `agent-vault` script and the
//! systemd user unit. A program that can change one of them runs its own code as the broker at
//! the next start, and gets the master password at the next unlock. A binary and a script where
//! only root can write help, but a program that runs as you can always add a unit of its own
//! in `~/.config/systemd/user`, which replaces the installed one. The broker cannot prevent
//! that. When the vault is locked and you did not expect it, look at
//! `systemctl --user cat agent-vault` before you unlock.

use std::{env, path::PathBuf, str::FromStr, time::Duration};

pub struct Config {
    pub port: u16,
    /// How long an approval for a login or an identity lasts.
    pub grant: Duration,
    /// How long a prompt waits for the person.
    pub prompt: Duration,
    /// How long one wait for the person lasts before the MCP tool asks the approvals again.
    pub wait: Duration,
    /// How long a password change waits for confirm or cancel.
    pub write_timeout: Duration,
    /// The repository whose releases have the desktop builds, as `owner/name`.
    pub github_repo: String,
    pub github_api: String,
    /// The push relay for the iPhone app. `None` sends no pushes.
    pub relay: Option<String>,
    /// The browse program that fills the browser. `None` looks for it at each fill.
    pub browse: Option<PathBuf>,
    pub github_token_file: PathBuf,
    pub data_dir: PathBuf,
    pub pending_dir: PathBuf,
    /// Where the person logs in and unlocks. See `control`.
    pub control_socket: PathBuf,
}

/// The relay for the published app build. Its owner sees only push tokens and encrypted blobs.
const DEFAULT_RELAY: &str = "https://agent-vault-relay.itshediog.workers.dev";

const NO_HOME: &str = "Cannot find the home directory: HOME is not set. Set HOME, or set AGENT_VAULT_DATA_DIR and AGENT_VAULT_GITHUB_TOKEN_FILE.";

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
        let config_file = |file: &str| match base("XDG_CONFIG_HOME") {
            Some(config) => Ok(config.join("agent-vault").join(file)),
            None => Ok(home()?.join(".config/agent-vault").join(file)),
        };
        Ok(Self {
            port: parsed(var("AGENT_VAULT_PORT")).unwrap_or(8787),
            grant: seconds("AGENT_VAULT_GRANT_SECONDS", 900),
            prompt: seconds("AGENT_VAULT_PROMPT_SECONDS", 180),
            wait: seconds("AGENT_VAULT_WAIT_SECONDS", 45),
            write_timeout: seconds("AGENT_VAULT_WRITE_SECONDS", 1800),
            github_repo: var("AGENT_VAULT_GITHUB_REPO").unwrap_or_else(|| "heditwo/agent-vault".to_owned()),
            github_api: secure_url("AGENT_VAULT_GITHUB_API", var("AGENT_VAULT_GITHUB_API"))?
                .unwrap_or_else(|| "https://api.github.com".to_owned()),
            relay: match var("AGENT_VAULT_RELAY").as_deref() {
                Some("off") => None,
                Some(url) => secure_url("AGENT_VAULT_RELAY", Some(url.to_owned()))?,
                None => Some(DEFAULT_RELAY.to_owned()),
            },
            browse: var("AGENT_VAULT_BROWSE").map(PathBuf::from),
            github_token_file: path("AGENT_VAULT_GITHUB_TOKEN_FILE", &|| config_file("github-token"))?,
            pending_dir: path("AGENT_VAULT_STATE_DIR", &|| Ok(data_dir.join("pending")))?,
            control_socket: path("AGENT_VAULT_CONTROL_SOCKET", &|| runtime("control.sock"))?,
            data_dir,
        })
    }
}

/// Refuses an address where a token would go in clear text: anything but `https://`, or
/// `http://` to this machine.
fn secure_url(name: &str, value: Option<String>) -> Result<Option<String>, String> {
    let Some(value) = value else { return Ok(None) };
    let secure = url::Url::parse(&value).is_ok_and(|url| match url.scheme() {
        "https" => url.host().is_some(),
        "http" => matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")),
        _ => false,
    });
    if !secure {
        return Err(format!(
            "{name} must be an https:// address. http:// is accepted only for 127.0.0.1, localhost and [::1]."
        ));
    }
    Ok(Some(value))
}

fn parsed<T: FromStr>(value: Option<String>) -> Option<T> {
    value.and_then(|value| value.parse().ok())
}
