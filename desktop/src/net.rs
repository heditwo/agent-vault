//! The connection to the broker: an iroh endpoint with this device's own key, a long poll for
//! open requests, and the commands the window and the overlay send.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use agent_vault_protocol::{ALPN, HistoryEntry, Item, Password, Request, Ticket, call, fetch};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey,
    endpoint::{Connection, presets},
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::install;

pub enum Command {
    Pair(String),
    Approve(String),
    Deny(String),
    CheckUpdate,
    InstallUpdate,
    LoadHistory,
    UnlockVault(Password),
    LockVault,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Link {
    #[default]
    Starting,
    NotPaired,
    Connecting,
    Connected,
    Offline(String),
}

/// The state of the vault on the broker, from the last `Pending` answer.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Vault {
    /// Not connected, or a broker that is older than the vault state.
    #[default]
    Unknown,
    /// The broker has no Bitwarden account.
    LoggedOut,
    Locked,
    Unlocked,
}

impl Vault {
    fn from_answer(state: &serde_json::Value) -> Self {
        match state.as_str() {
            Some("logged_out") => Vault::LoggedOut,
            Some("locked") => Vault::Locked,
            Some("unlocked") => Vault::Unlocked,
            _ => Vault::Unknown,
        }
    }
}

/// What a broker that is older than a request answers to it.
const UNKNOWN_REQUEST: &str = "The request is not valid.";

/// What the network thread shows: the window and the overlay each keep a copy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub link: Link,
    pub items: Vec<Item>,
    pub busy: Option<String>,
    pub message: Option<String>,
    /// A newer build the broker serves that this app did not install yet (short commit).
    pub update: Option<String>,
    /// Finished requests, newest first, once the History page asked for them.
    pub history: Option<Vec<HistoryEntry>>,
    pub vault: Vault,
    /// Why the last unlock failed, for the unlock card.
    pub unlock_error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Config {
    broker: EndpointId,
}

/// Where the app keeps its key, its broker and its settings.
pub fn dir() -> PathBuf {
    let set = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    let base = set("APPDATA")
        .or_else(|| set("XDG_CONFIG_HOME"))
        .or_else(|| set("HOME").map(|home| home.join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("agent-vault")
}

fn load_config() -> Option<Config> {
    serde_json::from_str(&fs::read_to_string(dir().join("config.json")).ok()?).ok()
}

fn save_config(config: &Config) -> Result<(), String> {
    fs::create_dir_all(dir()).map_err(|e| e.to_string())?;
    fs::write(dir().join("config.json"), serde_json::to_string_pretty(config).unwrap()).map_err(|e| e.to_string())
}

/// Lets only this user read the file. On Windows, `%AppData%` already gives that.
fn make_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let _ = path;
    Ok(())
}

/// The key that proves this device to the broker. A program that can read it can approve
/// requests as this device.
fn device_key() -> Result<SecretKey, String> {
    let path = dir().join("device.key");
    if let Ok(bytes) = fs::read(&path)
        && let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        // An older version made this file readable for all users on Linux.
        let _ = make_private(&path);
        return Ok(SecretKey::from_bytes(&bytes));
    }
    let key = SecretKey::generate();
    fs::create_dir_all(dir()).map_err(|e| e.to_string())?;
    // An empty file first, so the key is never in a file that other users can read.
    fs::write(&path, []).and_then(|()| make_private(&path)).map_err(|e| e.to_string())?;
    fs::write(&path, key.to_bytes()).map_err(|e| e.to_string())?;
    Ok(key)
}

fn device_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "This computer".into())
}

pub type Publish = Box<dyn Fn(Snapshot) + Send + 'static>;

struct Net {
    publish: Publish,
    snapshot: Snapshot,
}

impl Net {
    fn show(&mut self, change: impl FnOnce(&mut Snapshot)) {
        change(&mut self.snapshot);
        (self.publish)(self.snapshot.clone());
    }
}

pub fn start(publish: Publish, auto_update: Arc<AtomicBool>) -> mpsc::UnboundedSender<Command> {
    let (commands, receiver) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(run(Net { publish, snapshot: Snapshot::default() }, receiver, auto_update));
    });
    commands
}

async fn connect(endpoint: &Endpoint, broker: EndpointId) -> Result<Connection, String> {
    tokio::time::timeout(Duration::from_secs(20), endpoint.connect(EndpointAddr::new(broker), ALPN))
        .await
        .map_err(|_| "The vault does not answer.".to_owned())?
        .map_err(|e| format!("Cannot reach the vault: {e}"))
}

async fn run(mut net: Net, mut commands: mpsc::UnboundedReceiver<Command>, auto_update: Arc<AtomicBool>) {
    let endpoint = match device_key() {
        Ok(key) => Endpoint::builder(presets::N0).secret_key(key).bind().await.map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    let endpoint = match endpoint {
        Ok(endpoint) => endpoint,
        Err(e) => return net.show(|s| s.link = Link::Offline(format!("Network setup failed: {e}"))),
    };

    let (updates, mut update_rx) = mpsc::unbounded_channel::<Result<Polled, String>>();
    let mut connection: Option<Connection> = None;
    let mut retry = tokio::time::Instant::now();
    let mut update_check = tokio::time::Instant::now() + Duration::from_secs(20);

    loop {
        if connection.is_none() && tokio::time::Instant::now() >= retry {
            match load_config() {
                None => {
                    if net.snapshot.link != Link::NotPaired {
                        net.show(|s| s.link = Link::NotPaired);
                    }
                    retry = tokio::time::Instant::now() + Duration::from_secs(2);
                }
                Some(config) => {
                    net.show(|s| s.link = Link::Connecting);
                    match connect(&endpoint, config.broker).await {
                        Ok(conn) => {
                            tokio::spawn(poll(conn.clone(), updates.clone()));
                            connection = Some(conn);
                            net.show(|s| s.link = Link::Connected);
                        }
                        Err(e) => {
                            net.show(|s| s.link = Link::Offline(e));
                            retry = tokio::time::Instant::now() + Duration::from_secs(10);
                        }
                    }
                }
            }
        }

        let wake = retry.max(tokio::time::Instant::now() + Duration::from_millis(50));
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else { return };
                match command {
                    Command::Pair(ticket) => {
                        net.show(|s| { s.busy = Some("pair".into()); s.message = None; });
                        match pair(&endpoint, &ticket).await {
                            Ok(conn) => {
                                tokio::spawn(poll(conn.clone(), updates.clone()));
                                connection = Some(conn);
                                net.show(|s| { s.busy = None; s.link = Link::Connected; s.message = Some("Paired. Requests now show here.".into()); });
                            }
                            Err(e) => net.show(|s| { s.busy = None; s.message = Some(e); }),
                        }
                    }
                    Command::CheckUpdate => match connection.as_ref() {
                        None => net.show(|s| s.message = Some("Not connected to the vault.".into())),
                        Some(_) if install::BUILD == "dev" => net.show(|s| s.message = Some("Development builds do not update.".into())),
                        Some(conn) => match available(conn).await {
                            Ok(None) => net.show(|s| { s.update = None; s.message = Some("Agent Vault is up to date.".into()); }),
                            Ok(Some((commit, _))) => {
                                net.show(|s| { s.update = Some(commit.chars().take(7).collect()); s.message = None; });
                                if auto_update.load(Ordering::Relaxed) {
                                    update_check = tokio::time::Instant::now();
                                }
                            }
                            Err(e) => net.show(|s| s.message = Some(format!("Update check failed: {e}"))),
                        },
                    },
                    Command::LoadHistory => {
                        if let Some(conn) = connection.as_ref() {
                            match load_history(conn).await {
                                Ok(entries) => net.show(|s| s.history = Some(entries)),
                                Err(e) => net.show(|s| s.message = Some(format!("History failed: {e}"))),
                            }
                        }
                    }
                    Command::InstallUpdate => match connection.as_ref() {
                        None => net.show(|s| s.message = Some("Not connected to the vault.".into())),
                        Some(conn) => match available(conn).await {
                            Ok(Some((_, sha256))) => {
                                net.show(|s| { s.busy = Some("update".into()); s.message = Some("Installing the update…".into()); });
                                match install_update(conn, &sha256).await {
                                    Ok(()) => std::process::exit(0),
                                    Err(e) => net.show(|s| { s.busy = None; s.message = Some(format!("Update failed: {e}")); }),
                                }
                            }
                            Ok(None) => net.show(|s| { s.update = None; s.message = Some("agent-vault is up to date.".into()); }),
                            Err(e) => net.show(|s| s.message = Some(format!("Update check failed: {e}"))),
                        },
                    },
                    Command::UnlockVault(_) | Command::LockVault if connection.is_none() => {
                        net.show(|s| s.message = Some("Not connected to the vault.".into()));
                    }
                    Command::UnlockVault(password) => {
                        net.show(|s| { s.busy = Some("unlock".into()); s.unlock_error = None; });
                        let result = call(connection.as_ref().unwrap(), &Request::VaultUnlock { password }).await;
                        match result {
                            Ok(_) => net.show(|s| { s.busy = None; s.vault = Vault::Unlocked; }),
                            Err(e) if e == UNKNOWN_REQUEST => net.show(|s| { s.busy = None; s.unlock_error = Some("Update the broker to unlock from here.".into()); }),
                            Err(e) => net.show(|s| { s.busy = None; s.unlock_error = Some(e); }),
                        }
                    }
                    Command::LockVault => {
                        net.show(|s| { s.busy = Some("lock".into()); s.message = None; });
                        match call(connection.as_ref().unwrap(), &Request::VaultLock).await {
                            Ok(_) => net.show(|s| { s.busy = None; s.vault = Vault::Locked; }),
                            Err(e) if e == UNKNOWN_REQUEST => net.show(|s| { s.busy = None; s.message = Some("Update the broker to lock from here.".into()); }),
                            Err(e) => net.show(|s| { s.busy = None; s.message = Some(e); }),
                        }
                    }
                    Command::Approve(id) | Command::Deny(id) if connection.is_none() => {
                        let _ = id;
                        net.show(|s| s.message = Some("Not connected to the vault.".into()));
                    }
                    Command::Approve(id) => {
                        net.show(|s| { s.busy = Some(id.clone()); s.message = None; });
                        let result = call(connection.as_ref().unwrap(), &Request::Approve { id }).await;
                        net.show(|s| { s.busy = None; s.message = result.err(); });
                    }
                    Command::Deny(id) => {
                        net.show(|s| { s.busy = Some(id.clone()); s.message = None; });
                        let result = call(connection.as_ref().unwrap(), &Request::Deny { id }).await;
                        net.show(|s| { s.busy = None; s.message = result.err(); });
                    }
                }
            }
            update = update_rx.recv() => match update {
                Some(Ok(Polled { items, served, vault })) => {
                    let newer = served.filter(|commit| install::BUILD != "dev" && commit != install::BUILD);
                    let short = newer.as_ref().map(|commit| commit.chars().take(7).collect::<String>());
                    if short.is_some() && net.snapshot.update != short && auto_update.load(Ordering::Relaxed) {
                        update_check = tokio::time::Instant::now() + Duration::from_secs(3);
                    }
                    let changed = net.snapshot.items != items;
                    net.show(|s| {
                        s.items = items;
                        s.update = short;
                        if s.vault != vault {
                            s.unlock_error = None;
                        }
                        s.vault = vault;
                    });
                    if changed && net.snapshot.history.is_some() && let Some(conn) = connection.as_ref() {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if let Ok(entries) = load_history(conn).await {
                            net.show(|s| s.history = Some(entries));
                        }
                    }
                }
                Some(Err(e)) => {
                    connection = None;
                    retry = tokio::time::Instant::now() + Duration::from_secs(3);
                    net.show(|s| { s.items.clear(); s.vault = Vault::Unknown; s.link = Link::Offline(e); });
                }
                None => return,
            },
            _ = tokio::time::sleep_until(wake), if connection.is_none() => {}
            _ = tokio::time::sleep_until(update_check), if connection.is_some() => {
                update_check = tokio::time::Instant::now() + Duration::from_secs(3600);
                let conn = connection.as_ref().unwrap();
                match available(conn).await {
                    Ok(None) => net.show(|s| s.update = None),
                    Ok(Some((commit, sha256))) => {
                        let idle = net.snapshot.items.is_empty() && net.snapshot.busy.is_none();
                        if auto_update.load(Ordering::Relaxed) && idle {
                            net.show(|s| { s.update = Some(commit.chars().take(7).collect()); s.busy = Some("update".into()); });
                            match install_update(conn, &sha256).await {
                                Ok(()) => std::process::exit(0),
                                Err(e) => net.show(|s| { s.busy = None; s.message = Some(format!("Update failed: {e}")); }),
                            }
                        } else {
                            if auto_update.load(Ordering::Relaxed) {
                                update_check = tokio::time::Instant::now() + Duration::from_secs(60);
                            }
                            net.show(|s| s.update = Some(commit.chars().take(7).collect()));
                        }
                    }
                    Err(e) => net.show(|s| s.message = Some(format!("Update check failed: {e}"))),
                }
            }
        }
    }
}

/// One answer of the long poll.
struct Polled {
    items: Vec<Item>,
    /// The commit of the build that the broker serves.
    served: Option<String>,
    vault: Vault,
}

async fn poll(connection: Connection, updates: mpsc::UnboundedSender<Result<Polled, String>>) {
    let mut since = 0u64;
    loop {
        let answer = match tokio::time::timeout(
            Duration::from_secs(35),
            call(&connection, &Request::Pending { since, wait: 25 }),
        )
        .await
        {
            Ok(answer) => answer,
            Err(_) => Err("The vault stopped answering.".into()),
        };
        let result = answer.and_then(|answer| {
            since = answer["version"].as_u64().unwrap_or(since);
            let items = serde_json::from_value::<Vec<Item>>(answer["items"].clone()).map_err(|e| e.to_string())?;
            Ok(Polled {
                items,
                served: answer["update"].as_str().map(str::to_owned),
                vault: Vault::from_answer(&answer["vault"]),
            })
        });
        let failed = result.is_err();
        if updates.send(result).is_err() || failed {
            return;
        }
    }
}

async fn pair(endpoint: &Endpoint, ticket: &str) -> Result<Connection, String> {
    let ticket: Ticket = ticket.parse()?;
    let conn = connect(endpoint, ticket.broker).await?;
    call(&conn, &Request::PairStart { token: ticket.token, name: device_name(), passkey: false }).await?;
    save_config(&Config { broker: ticket.broker })?;
    Ok(conn)
}

/// The build the broker serves, when it differs from this one: (commit, sha256).
async fn available(connection: &Connection) -> Result<Option<(String, String)>, String> {
    if install::BUILD == "dev" {
        return Ok(None);
    }
    let info = call(connection, &Request::UpdateInfo).await?;
    let update = &info["update"];
    let (Some(commit), Some(sha256)) = (update["commit"].as_str(), update["sha256"].as_str()) else {
        return Ok(None);
    };
    Ok((commit != install::BUILD).then(|| (commit.to_owned(), sha256.to_owned())))
}

/// Downloads the build, checks it, and starts it. On success this process must exit.
async fn install_update(connection: &Connection, sha256: &str) -> Result<(), String> {
    let bytes = fetch(connection, &Request::UpdateDownload).await?;
    use sha2::Digest as _;
    let digest: String = sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if !digest.eq_ignore_ascii_case(sha256) {
        return Err("The download does not match its checksum.".into());
    }
    install::apply_update(&bytes)
}

async fn load_history(connection: &Connection) -> Result<Vec<HistoryEntry>, String> {
    let answer = call(connection, &Request::History { limit: 200 }).await?;
    serde_json::from_value(answer["entries"].clone()).map_err(|e| e.to_string())
}
