//! The connection to the broker: an iroh endpoint with this device's own key, a long poll for
//! open requests, and the commands the window and the overlay send.

use std::{fs, path::PathBuf, time::Duration};

use agent_vault_protocol::{ALPN, Item, ORIGIN, Request, Ticket, call, fetch};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey,
    endpoint::{Connection, presets},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::{hello, install};

pub enum Command {
    Pair(String),
    Approve(String),
    Deny(String),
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

/// What the network thread shows: the window and the overlay each keep a copy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub link: Link,
    pub items: Vec<Item>,
    pub busy: Option<String>,
    pub message: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Config {
    broker: EndpointId,
}

fn dir() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME"))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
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

fn device_key() -> Result<SecretKey, String> {
    let path = dir().join("device.key");
    if let Ok(bytes) = fs::read(&path)
        && let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Ok(SecretKey::from_bytes(&bytes));
    }
    let key = SecretKey::generate();
    fs::create_dir_all(dir()).map_err(|e| e.to_string())?;
    fs::write(&path, key.to_bytes()).map_err(|e| e.to_string())?;
    Ok(key)
}

fn device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "This computer".into())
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

pub fn start(publish: Publish) -> mpsc::UnboundedSender<Command> {
    let (commands, receiver) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(run(Net { publish, snapshot: Snapshot::default() }, receiver));
    });
    commands
}

async fn connect(endpoint: &Endpoint, broker: EndpointId) -> Result<Connection, String> {
    tokio::time::timeout(Duration::from_secs(20), endpoint.connect(EndpointAddr::new(broker), ALPN))
        .await
        .map_err(|_| "The vault does not answer.".to_owned())?
        .map_err(|e| format!("Cannot reach the vault: {e}"))
}

async fn run(mut net: Net, mut commands: mpsc::UnboundedReceiver<Command>) {
    let endpoint = match device_key() {
        Ok(key) => Endpoint::builder(presets::N0).secret_key(key).bind().await.map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    let endpoint = match endpoint {
        Ok(endpoint) => endpoint,
        Err(e) => return net.show(|s| s.link = Link::Offline(format!("Network setup failed: {e}"))),
    };

    let (updates, mut update_rx) = mpsc::unbounded_channel::<Result<Vec<Item>, String>>();
    let mut connection: Option<Connection> = None;
    let mut retry = tokio::time::Instant::now();
    let mut update_check = tokio::time::Instant::now() + Duration::from_secs(20);

    loop {
        if connection.is_none() && tokio::time::Instant::now() >= retry {
            match load_config() {
                None => net.show(|s| s.link = Link::NotPaired),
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
                    Command::Approve(id) | Command::Deny(id) if connection.is_none() => {
                        let _ = id;
                        net.show(|s| s.message = Some("Not connected to the vault.".into()));
                    }
                    Command::Approve(id) => {
                        net.show(|s| { s.busy = Some(id.clone()); s.message = None; });
                        let result = approve(connection.as_ref().unwrap(), &id).await;
                        net.show(|s| { s.busy = None; s.message = result.err().filter(|e| !e.contains("cancelled")); });
                    }
                    Command::Deny(id) => {
                        net.show(|s| { s.busy = Some(id.clone()); s.message = None; });
                        let result = call(connection.as_ref().unwrap(), &Request::Deny { id }).await;
                        net.show(|s| { s.busy = None; s.message = result.err(); });
                    }
                }
            }
            update = update_rx.recv() => match update {
                Some(Ok(items)) => net.show(|s| s.items = items),
                Some(Err(e)) => {
                    connection = None;
                    retry = tokio::time::Instant::now() + Duration::from_secs(3);
                    net.show(|s| { s.items.clear(); s.link = Link::Offline(e); });
                }
                None => return,
            },
            _ = tokio::time::sleep_until(wake), if connection.is_none() => {}
            _ = tokio::time::sleep_until(update_check), if connection.is_some() => {
                update_check = tokio::time::Instant::now() + Duration::from_secs(6 * 3600);
                if net.snapshot.items.is_empty() && net.snapshot.busy.is_none() {
                    match update(connection.as_ref().unwrap()).await {
                        Ok(false) => {}
                        Ok(true) => std::process::exit(0),
                        Err(e) => net.show(|s| s.message = Some(format!("Update failed: {e}"))),
                    }
                }
            }
        }
    }
}

async fn poll(connection: Connection, updates: mpsc::UnboundedSender<Result<Vec<Item>, String>>) {
    let mut since = 0u64;
    loop {
        let answer = call(&connection, &Request::Pending { since, wait: 25 }).await;
        let result = answer.and_then(|answer| {
            since = answer["version"].as_u64().unwrap_or(since);
            serde_json::from_value::<Vec<Item>>(answer["items"].clone()).map_err(|e| e.to_string())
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
    let started = call(&conn, &Request::PairStart { token: ticket.token.clone(), name: device_name() }).await?;
    let options = started["options"].clone();
    let credential = tokio::task::spawn_blocking(move || hello::register(&options, ORIGIN))
        .await
        .map_err(|e| e.to_string())??;
    let ceremony = started["ceremony"].as_str().unwrap_or_default().to_owned();
    call(&conn, &Request::PairFinish { token: ticket.token, ceremony, credential }).await?;
    save_config(&Config { broker: ticket.broker })?;
    Ok(conn)
}

async fn approve(connection: &Connection, id: &str) -> Result<(), String> {
    let started = call(connection, &Request::ApproveStart { id: id.to_owned() }).await?;
    let options = started["options"].clone();
    let credential: Value = tokio::task::spawn_blocking(move || hello::approve(&options, ORIGIN))
        .await
        .map_err(|e| e.to_string())??;
    let ceremony = started["ceremony"].as_str().unwrap_or_default().to_owned();
    call(connection, &Request::ApproveFinish { ceremony, credential }).await?;
    Ok(())
}

/// Installs the build the broker serves when it differs from this one. True: the new build is
/// starting and this process must exit.
async fn update(connection: &Connection) -> Result<bool, String> {
    if install::BUILD == "dev" {
        return Ok(false);
    }
    let info = call(connection, &Request::UpdateInfo).await?;
    let update = &info["update"];
    let (Some(commit), Some(expected)) = (update["commit"].as_str(), update["sha256"].as_str()) else {
        return Ok(false);
    };
    if commit == install::BUILD {
        return Ok(false);
    }
    let bytes = fetch(connection, &Request::UpdateDownload).await?;
    use sha2::Digest as _;
    let digest: String = sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if !digest.eq_ignore_ascii_case(expected) {
        return Err("The download does not match its checksum.".into());
    }
    install::apply_update(&bytes)?;
    Ok(true)
}
