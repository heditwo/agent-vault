//! The desktop app's connection to the broker: an iroh endpoint with the device's own key, a
//! long poll for open requests, and the commands that the app's window, corner card and tray
//! send. It has no window of its own, so the broker's tests run it against a real broker.

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use agent_vault_protocol::{
    ALPN, HistoryEntry, Item, NOT_PAIRED, Password, PushRegistration, Request, Ticket, call, fetch,
};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey,
    endpoint::{Connection, presets},
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// What the app gives to [`start`].
pub struct Options {
    /// Where the device key and the saved broker are.
    pub dir: PathBuf,
    /// The commit of this build. A build named `dev` does not update.
    pub build: String,
    /// When the commit of this build was made, in Unix seconds. The app shows and installs only
    /// a build of a later commit. Without it, the app takes no build as an update.
    pub built: Option<u64>,
    /// The name of this device, for a ticket that has no name.
    pub device_name: String,
    pub auto_update: Arc<AtomicBool>,
    /// Replaces the app with the build in these bytes. After `Ok`, the app must end.
    pub install: Install,
    pub publish: Publish,
    /// The address of a broker on this machine. The app then uses no relay and no address
    /// lookup.
    pub local_broker: Option<SocketAddr>,
    /// The key that proves this device, when the app keeps it in a store of its own, such as
    /// the iPhone's keychain. The key is then in no file in `dir`.
    pub device_key: Option<[u8; 32]>,
}

pub type Install = Box<dyn Fn(&[u8]) -> Result<(), String> + Send + 'static>;

pub enum Command {
    Pair(String),
    Unpair,
    Approve(String),
    Deny(String),
    CheckUpdate,
    InstallUpdate,
    LoadHistory,
    UnlockVault(Password),
    LockVault,
    DismissNotice,
    /// Where the broker sends this phone's pushes. Sent again after each new connection.
    RegisterPush(PushRegistration),
    /// A Live Activity that the phone shows for an open request.
    RegisterActivity {
        id: String,
        token: String,
    },
    /// Connects again now. The iPhone app sends it when it comes back to the screen: iOS closed
    /// the connection while the app was in the background.
    Reconnect,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Link {
    #[default]
    Connecting,
    NotPaired,
    Connected,
    /// Why the vault cannot be reached. The app tries again while it shows this.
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

/// The command that runs now. Its button shows it, and the other buttons wait.
#[derive(Clone, Debug, PartialEq)]
pub enum Busy {
    Pair,
    Unpair,
    Unlock,
    Lock,
    Update,
    Approve(String),
    Deny(String),
}

/// A short message at the bottom of the window: the result of a command.
#[derive(Clone, Debug, PartialEq)]
pub struct Notice {
    pub text: String,
    pub error: bool,
}

impl Notice {
    fn info(text: impl Into<String>) -> Self {
        Notice { text: text.into(), error: false }
    }

    fn error(text: impl Into<String>) -> Self {
        Notice { text: text.into(), error: true }
    }
}

impl Notice {
    /// How long the notice stays without a click: the time to read it, and more for an error.
    fn shows(&self) -> Duration {
        let reading = Duration::from_millis(3000 + 60 * self.text.chars().count() as u64);
        reading.clamp(Duration::from_secs(if self.error { 10 } else { 4 }), Duration::from_secs(20))
    }
}

const RETRY: Duration = Duration::from_secs(10);
/// A failed try shows "Offline" only after this long without a connection. Before that the app
/// keeps "Connecting…": the first try after a start or a wake often fails while the network
/// finds a path.
const OFFLINE_AFTER: Duration = Duration::from_secs(15);

/// The wait before the next try: 1, 2, 4, 8, then 10 seconds.
fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1u64 << failures.saturating_sub(1).min(4)).min(RETRY)
}

/// The longest wait for an answer to a command. Without a limit, a broker that stops answering
/// blocks all the commands that come after, Deny and Lock too.
const ANSWER_LIMIT: Duration = Duration::from_secs(15);
/// An unlock derives the vault keys from the master password on the vault machine first.
const UNLOCK_LIMIT: Duration = Duration::from_secs(60);
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(300);
const NO_ANSWER: &str = "The vault did not answer in time.";

/// What a broker that is older than a request answers to it.
const UNKNOWN_REQUEST: &str = "The request is not valid.";
const NOT_CONNECTED: &str = "Not connected to the vault.";

/// What the network thread shows: the window and the overlay each keep a copy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub link: Link,
    pub items: Vec<Item>,
    pub busy: Option<Busy>,
    pub notice: Option<Notice>,
    /// A newer build the broker serves that this app did not install yet (short commit).
    pub update: Option<String>,
    /// Finished requests, newest first, once the History page asked for them.
    pub history: Option<Vec<HistoryEntry>>,
    pub vault: Vault,
    /// Why the last unlock failed, for the unlock card.
    pub unlock_error: Option<String>,
    /// Why the last pairing failed, for the pairing card.
    pub pair_error: Option<String>,
    /// The key of the broker that this app is paired with, as the ticket had it.
    pub broker: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Config {
    broker: EndpointId,
}

fn load_config(dir: &Path) -> Option<Config> {
    serde_json::from_str(&fs::read_to_string(dir.join("config.json")).ok()?).ok()
}

fn save_config(dir: &Path, config: &Config) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("config.json"), serde_json::to_string_pretty(config).unwrap()).map_err(|e| e.to_string())
}

/// Removes the saved broker. The device key stays: it is this PC, not the pairing.
fn forget_config(dir: &Path) -> Result<(), String> {
    match fs::remove_file(dir.join("config.json")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// Lets only this user read the file. On Windows, the user's profile folder already gives that.
fn make_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let _ = path;
    Ok(())
}

/// The key that proves this device to the broker. A program that can read it can approve
/// requests as this device.
fn device_key(dir: &Path) -> Result<SecretKey, String> {
    let path = dir.join("device.key");
    if let Ok(bytes) = fs::read(&path)
        && let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        // An older version made this file readable for all users on Linux.
        let _ = make_private(&path);
        return Ok(SecretKey::from_bytes(&bytes));
    }
    let key = SecretKey::generate();
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // An empty file first, so the key is never in a file that other users can read.
    fs::write(&path, []).and_then(|()| make_private(&path)).map_err(|e| e.to_string())?;
    fs::write(&path, key.to_bytes()).map_err(|e| e.to_string())?;
    Ok(key)
}

pub type Publish = Box<dyn Fn(Snapshot) + Send + 'static>;

struct Net {
    publish: Publish,
    snapshot: Snapshot,
    /// When the notice goes away without a click.
    notice_ends: Option<tokio::time::Instant>,
    dir: PathBuf,
    build: String,
    built: Option<u64>,
    device_name: String,
    install: Install,
    auto_update: Arc<AtomicBool>,
    device_key: Option<[u8; 32]>,
}

impl Net {
    fn show(&mut self, change: impl FnOnce(&mut Snapshot)) {
        let before = self.snapshot.notice.clone();
        change(&mut self.snapshot);
        if self.snapshot.notice != before {
            self.notice_ends = self.snapshot.notice.as_ref().map(|notice| tokio::time::Instant::now() + notice.shows());
        }
        (self.publish)(self.snapshot.clone());
    }

    /// Ends the running command with an error notice.
    fn fail(&mut self, text: impl Into<String>) {
        let notice = Notice::error(text);
        self.show(|s| {
            s.busy = None;
            s.notice = Some(notice);
        });
    }

    /// The state of an app with no broker, with one notice that says why.
    fn unpaired(&mut self, notice: Option<Notice>) {
        self.show(|s| *s = Snapshot { link: Link::NotPaired, notice, ..Snapshot::default() });
    }
}

/// What a task of one connection sends to the loop, with the generation of that connection.
enum Event {
    Connected(Result<Connection, String>),
    Polled(Result<Polled, String>),
}

/// The connection in use, or the try to make one. A task of an older connection can still
/// send an event, and `generation` tells that event apart from an event of this one.
struct Session {
    endpoint: Endpoint,
    local_broker: Option<SocketAddr>,
    connection: Option<Connection>,
    connecting: bool,
    generation: u64,
    events: mpsc::UnboundedSender<(u64, Event)>,
}

impl Session {
    /// Tries to connect in a task of its own, so that the loop still runs the commands: a try
    /// can take 20 seconds.
    fn connect(&mut self, broker: EndpointId) {
        self.close();
        self.connecting = true;
        let (endpoint, events, generation) = (self.endpoint.clone(), self.events.clone(), self.generation);
        let local = self.local_broker;
        tokio::spawn(async move {
            let _ = events.send((generation, Event::Connected(connect(&endpoint, broker, local).await)));
        });
    }

    fn open(&mut self, connection: Connection) {
        self.close();
        tokio::spawn(poll(connection.clone(), self.generation, self.events.clone()));
        self.connection = Some(connection);
    }

    fn close(&mut self) {
        self.generation += 1;
        self.connecting = false;
        if let Some(old) = self.connection.take() {
            old.close(0u32.into(), b"closed");
        }
    }
}

/// Starts the connection on a thread of its own. It ends when the sender is dropped.
pub fn start(options: Options) -> mpsc::UnboundedSender<Command> {
    let (commands, receiver) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        let net = Net {
            publish: options.publish,
            snapshot: Snapshot::default(),
            notice_ends: None,
            dir: options.dir,
            build: options.build,
            built: options.built,
            device_name: options.device_name,
            install: options.install,
            auto_update: options.auto_update,
            device_key: options.device_key,
        };
        runtime.block_on(run(net, receiver, options.local_broker));
    });
    commands
}

async fn bind(dir: &Path, own_key: Option<[u8; 32]>, local: bool) -> Result<Endpoint, String> {
    let key = match own_key {
        Some(bytes) => SecretKey::from_bytes(&bytes),
        None => device_key(dir)?,
    };
    let builder = if local { Endpoint::builder(presets::Minimal) } else { Endpoint::builder(presets::N0) };
    builder.secret_key(key).bind().await.map_err(|e| e.to_string())
}

async fn connect(endpoint: &Endpoint, broker: EndpointId, local: Option<SocketAddr>) -> Result<Connection, String> {
    let address = match local {
        Some(local) => EndpointAddr::new(broker).with_ip_addr(local),
        None => EndpointAddr::new(broker),
    };
    tokio::time::timeout(Duration::from_secs(20), endpoint.connect(address, ALPN))
        .await
        .map_err(|_| "The vault machine did not answer.".to_owned())?
        .map_err(|e| e.to_string())
}

fn short(commit: &str) -> String {
    commit.chars().take(7).collect()
}

async fn run(mut net: Net, mut commands: mpsc::UnboundedReceiver<Command>, local_broker: Option<SocketAddr>) {
    let endpoint = loop {
        match bind(&net.dir, net.device_key, local_broker.is_some()).await {
            Ok(endpoint) => break endpoint,
            Err(e) => {
                net.show(|s| s.link = Link::Offline(format!("The network did not start: {e}")));
                tokio::time::sleep(RETRY).await;
            }
        }
    };
    let auto_update = net.auto_update.clone();

    let (events, mut event_rx) = mpsc::unbounded_channel();
    let mut session = Session { endpoint, local_broker, connection: None, connecting: false, generation: 0, events };
    let mut retry = tokio::time::Instant::now();
    // The failed tries since the last connection, and when the first of them was.
    let mut failures = 0u32;
    let mut offline_since: Option<tokio::time::Instant> = None;
    let mut update_check = tokio::time::Instant::now() + Duration::from_secs(20);
    // The History page asked for its list while there was no connection.
    let mut history_wanted = false;
    // The push address, for each new connection, and the Live Activities that wait for one.
    let mut push: Option<PushRegistration> = None;
    let mut activities: Vec<Request> = Vec::new();

    loop {
        if session.connection.is_none() && !session.connecting && tokio::time::Instant::now() >= retry {
            match load_config(&net.dir) {
                None => {
                    if net.snapshot.link != Link::NotPaired {
                        net.show(|s| s.link = Link::NotPaired);
                    }
                    retry = tokio::time::Instant::now() + Duration::from_secs(2);
                }
                Some(config) => {
                    // A new try keeps the reason of the last failure on screen: the window
                    // does not change at each try while the vault machine is off.
                    let broker = Some(config.broker.to_string());
                    if !matches!(net.snapshot.link, Link::Offline(_)) || net.snapshot.broker != broker {
                        net.show(|s| {
                            if !matches!(s.link, Link::Offline(_)) {
                                s.link = Link::Connecting;
                            }
                            s.broker = broker;
                        });
                    }
                    session.connect(config.broker);
                }
            }
        }

        let wake = retry.max(tokio::time::Instant::now() + Duration::from_millis(50));
        let notice_ends = net.notice_ends;
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else { return };
                match command {
                    Command::Pair(ticket) => {
                        net.show(|s| { s.busy = Some(Busy::Pair); s.pair_error = None; s.notice = None; });
                        match pair(&net, &session, &ticket).await {
                            Ok((conn, broker)) => {
                                send_quietly(conn.clone(), push.clone().map(|push| Request::RegisterPush { push }));
                                session.open(conn);
                                net.show(|s| {
                                    *s = Snapshot {
                                        link: Link::Connected,
                                        broker: Some(broker.to_string()),
                                        notice: Some(Notice::info("Paired with the vault.")),
                                        ..Snapshot::default()
                                    };
                                });
                            }
                            Err(e) => net.show(|s| { s.busy = None; s.pair_error = Some(e); }),
                        }
                    }
                    Command::Unpair => {
                        net.show(|s| { s.busy = Some(Busy::Unpair); s.notice = None; });
                        // The broker removes this PC from its list. Without that, the PC stays
                        // there until the person removes it on the vault machine.
                        let told = match session.connection.as_ref() {
                            Some(conn) => tokio::time::timeout(Duration::from_secs(5), call(conn, &Request::Unpair))
                                .await
                                .is_ok_and(|answer| answer.is_ok()),
                            None => false,
                        };
                        match forget_config(&net.dir) {
                            Ok(()) => {
                                session.close();
                                retry = tokio::time::Instant::now();
                                net.unpaired((!told).then(|| {
                                    Notice::info("The vault still lists this PC. To remove it there, run: agent-vault device remove")
                                }));
                            }
                            Err(e) => net.fail(format!("The pairing was not removed: {e}")),
                        }
                    }
                    Command::DismissNotice => net.show(|s| s.notice = None),
                    Command::RegisterPush(registration) => {
                        push = Some(registration);
                        if let Some(conn) = session.connection.clone() {
                            send_quietly(conn, push.clone().map(|push| Request::RegisterPush { push }));
                        }
                    }
                    Command::Reconnect => {
                        if session.connection.is_some() {
                            session.close();
                            net.show(|s| { s.items.clear(); s.busy = None; s.link = Link::Connecting; });
                        }
                        retry = tokio::time::Instant::now();
                    }
                    Command::RegisterActivity { id, token } => match session.connection.clone() {
                        Some(conn) => send_quietly(conn, Some(Request::RegisterActivity { id, token })),
                        None => activities.push(Request::RegisterActivity { id, token }),
                    },
                    Command::LoadHistory => {
                        history_wanted = session.connection.is_none();
                        load_history_into(&mut net, &session).await;
                    }
                    command => match session.connection.clone() {
                        None => net.fail(NOT_CONNECTED),
                        Some(conn) => {
                            let check_now = run_command(&mut net, &conn, command).await;
                            if check_now && auto_update.load(Ordering::Relaxed) {
                                update_check = tokio::time::Instant::now();
                            }
                        }
                    },
                }
            }
            event = event_rx.recv() => match event {
                Some((from, _)) if from != session.generation => {}
                Some((_, Event::Connected(Ok(conn)))) => {
                    send_quietly(conn.clone(), push.clone().map(|push| Request::RegisterPush { push }));
                    for request in activities.drain(..) {
                        send_quietly(conn.clone(), Some(request));
                    }
                    session.open(conn);
                    // The failures count until a poll works: a broker that accepts the
                    // connection but sends a bad answer must not make a tight loop.
                    offline_since = None;
                    net.show(|s| s.link = Link::Connected);
                    if std::mem::take(&mut history_wanted) {
                        load_history_into(&mut net, &session).await;
                    }
                }
                Some((_, Event::Connected(Err(e)))) => {
                    session.close();
                    failures += 1;
                    let now = tokio::time::Instant::now();
                    retry = now + backoff(failures);
                    if now.duration_since(*offline_since.get_or_insert(now)) >= OFFLINE_AFTER {
                        net.show(|s| s.link = Link::Offline(e));
                    }
                }
                Some((_, Event::Polled(Ok(Polled { items, served, served_time, vault })))) => {
                    failures = 0;
                    let newer = served.filter(|commit| is_newer(&net.build, net.built, commit, served_time));
                    let newer = newer.as_deref().map(short);
                    let changed = net.snapshot.items != items;
                    let update_changed = net.snapshot.update != newer;
                    let vault_changed = net.snapshot.vault != vault;
                    if newer.is_some() && update_changed && auto_update.load(Ordering::Relaxed) {
                        update_check = tokio::time::Instant::now() + Duration::from_secs(3);
                    }
                    // The update waited for the open requests. They are answered now.
                    if changed && items.is_empty() && newer.is_some() && auto_update.load(Ordering::Relaxed) {
                        update_check = tokio::time::Instant::now() + Duration::from_secs(3);
                    }
                    if changed || update_changed || vault_changed {
                        net.show(|s| {
                            s.items = items;
                            s.update = newer;
                            if s.vault != vault {
                                s.unlock_error = None;
                            }
                            s.vault = vault;
                        });
                    }
                    if changed && net.snapshot.history.is_some() {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        load_history_into(&mut net, &session).await;
                    }
                }
                // The person removed this PC on the vault machine. A new try gets the same
                // answer, so the app goes back to the pairing card.
                Some((_, Event::Polled(Err(e)))) if e == NOT_PAIRED => {
                    session.close();
                    let _ = forget_config(&net.dir);
                    retry = tokio::time::Instant::now();
                    net.unpaired(Some(Notice::info("This PC was removed from the vault.")));
                }
                // The connection dropped, or the answer was not valid. Connect again after the
                // same wait as after a failed connection: most often the connection comes back
                // at the first try, and a broker that always sends a bad answer does not make a
                // tight loop.
                Some((_, Event::Polled(Err(_)))) => {
                    session.close();
                    failures += 1;
                    let now = tokio::time::Instant::now();
                    retry = now + backoff(failures);
                    offline_since.get_or_insert(now);
                    net.show(|s| { s.items.clear(); s.busy = None; s.link = Link::Connecting; });
                }
                None => return,
            },
            _ = tokio::time::sleep_until(wake), if session.connection.is_none() && !session.connecting => {}
            _ = tokio::time::sleep_until(notice_ends.unwrap_or(wake)), if notice_ends.is_some() => {
                net.show(|s| s.notice = None);
            }
            _ = tokio::time::sleep_until(update_check), if session.connection.is_some() => {
                update_check = tokio::time::Instant::now() + Duration::from_secs(3600);
                let Some(conn) = session.connection.clone() else { continue };
                // This check runs with no click, so a failure shows nothing. The next check
                // tries again.
                match available(&conn, &net.build, net.built).await {
                    Ok(None) => net.show(|s| s.update = None),
                    Ok(Some(update)) => {
                        let idle = net.snapshot.items.is_empty() && net.snapshot.busy.is_none();
                        if auto_update.load(Ordering::Relaxed) && idle {
                            net.show(|s| { s.update = Some(short(&update.commit)); s.busy = Some(Busy::Update); });
                            install(&mut net, &conn, &update).await;
                        } else {
                            if auto_update.load(Ordering::Relaxed) {
                                update_check = tokio::time::Instant::now() + Duration::from_secs(60);
                            }
                            net.show(|s| s.update = Some(short(&update.commit)));
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

/// Runs a command that needs the broker. True when the app must look for an update now.
async fn run_command(net: &mut Net, conn: &Connection, command: Command) -> bool {
    // The message of an earlier command is about that command.
    if net.snapshot.notice.is_some() {
        net.show(|s| s.notice = None);
    }
    match command {
        Command::CheckUpdate if net.build == "dev" => {
            net.show(|s| s.notice = Some(Notice::info("Development builds do not update.")));
        }
        Command::CheckUpdate => match available(conn, &net.build, net.built).await {
            Ok(None) => net.show(|s| {
                s.update = None;
                s.notice = Some(Notice::info("Agent Vault is up to date."));
            }),
            Ok(Some(update)) => {
                net.show(|s| s.update = Some(short(&update.commit)));
                return true;
            }
            Err(e) => net.fail(format!("The update check failed: {e}")),
        },
        Command::InstallUpdate => match available(conn, &net.build, net.built).await {
            Ok(Some(update)) => {
                net.show(|s| s.busy = Some(Busy::Update));
                install(net, conn, &update).await;
            }
            Ok(None) => net.show(|s| {
                s.update = None;
                s.notice = Some(Notice::info("Agent Vault is up to date."));
            }),
            Err(e) => net.fail(format!("The update check failed: {e}")),
        },
        Command::UnlockVault(password) => {
            net.show(|s| {
                s.busy = Some(Busy::Unlock);
                s.unlock_error = None;
            });
            let result = call_within(UNLOCK_LIMIT, conn, &Request::VaultUnlock { password }).await;
            net.show(|s| {
                s.busy = None;
                match result {
                    Ok(_) => s.vault = Vault::Unlocked,
                    Err(e) => s.unlock_error = Some(too_old(e, "unlock")),
                }
            });
        }
        Command::LockVault => {
            net.show(|s| s.busy = Some(Busy::Lock));
            match call_within(ANSWER_LIMIT, conn, &Request::VaultLock).await {
                Ok(_) => net.show(|s| {
                    s.busy = None;
                    s.vault = Vault::Locked;
                }),
                Err(e) => net.fail(too_old(e, "lock")),
            }
        }
        Command::Approve(id) => {
            net.show(|s| s.busy = Some(Busy::Approve(id.clone())));
            answer(net, call_within(ANSWER_LIMIT, conn, &Request::Approve { id }).await);
        }
        Command::Deny(id) => {
            net.show(|s| s.busy = Some(Busy::Deny(id.clone())));
            answer(net, call_within(ANSWER_LIMIT, conn, &Request::Deny { id }).await);
        }
        Command::Pair(_)
        | Command::Unpair
        | Command::LoadHistory
        | Command::DismissNotice
        | Command::RegisterPush(_)
        | Command::RegisterActivity { .. }
        | Command::Reconnect => {}
    }
    false
}

async fn call_within(limit: Duration, connection: &Connection, request: &Request) -> Result<serde_json::Value, String> {
    tokio::time::timeout(limit, call(connection, request)).await.unwrap_or_else(|_| Err(NO_ANSWER.into()))
}

/// Sends a request that the person does not wait for. A failure shows nothing: the next
/// connection sends the push address again.
fn send_quietly(conn: Connection, request: Option<Request>) {
    if let Some(request) = request {
        tokio::spawn(async move {
            let _ = call(&conn, &request).await;
        });
    }
}

/// Ends an Approve or a Deny. The request leaves the list with the next answer of the poll.
fn answer(net: &mut Net, result: Result<serde_json::Value, String>) {
    match result {
        Ok(_) => net.show(|s| s.busy = None),
        Err(e) => net.fail(e),
    }
}

/// The broker's refusal of a request that it does not know, in words for the person.
fn too_old(error: String, action: &str) -> String {
    if error == UNKNOWN_REQUEST {
        format!("Update agent-vault on the vault machine to {action} from here.")
    } else {
        error
    }
}

/// Installs the build. After that the app ends, so the window keeps "Installing" until then.
async fn install(net: &mut Net, conn: &Connection, update: &Update) {
    if let Err(e) = install_update(conn, update, &net.install).await {
        net.fail(format!("The update did not install. {e}"));
    }
}

async fn load_history_into(net: &mut Net, session: &Session) {
    let Some(conn) = session.connection.as_ref() else { return };
    match load_history(conn).await {
        Ok(entries) => net.show(|s| s.history = Some(entries)),
        Err(e) => net.fail(format!("The history did not load: {e}")),
    }
}

/// One answer of the long poll.
struct Polled {
    items: Vec<Item>,
    /// The commit of the build that the broker serves, and when that commit was made.
    served: Option<String>,
    served_time: Option<u64>,
    vault: Vault,
}

/// How long the poll waits before the next request. A real broker answers a round before the
/// wait ends only when the version changed.
fn poll_wait(took: Duration, version_changed: bool) -> Duration {
    let minimum = if version_changed { Duration::from_millis(250) } else { Duration::from_secs(1) };
    minimum.saturating_sub(took)
}

async fn poll(connection: Connection, generation: u64, events: mpsc::UnboundedSender<(u64, Event)>) {
    let mut since = 0u64;
    loop {
        let started = tokio::time::Instant::now();
        let before = since;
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
                served_time: answer["update_time"].as_u64(),
                vault: Vault::from_answer(&answer["vault"]),
            })
        });
        let failed = result.is_err();
        let wait = poll_wait(started.elapsed(), since != before);
        if events.send((generation, Event::Polled(result))).is_err() || failed {
            return;
        }
        tokio::time::sleep(wait).await;
    }
}

async fn pair(net: &Net, session: &Session, ticket: &str) -> Result<(Connection, EndpointId), String> {
    let ticket: Ticket = ticket.parse()?;
    let conn = connect(&session.endpoint, ticket.broker, session.local_broker).await?;
    let start = Request::PairStart { token: ticket.token, name: net.device_name.clone(), passkey: false };
    call_within(ANSWER_LIMIT, &conn, &start).await?;
    save_config(&net.dir, &Config { broker: ticket.broker })?;
    Ok((conn, ticket.broker))
}

/// True when this app may show and install the build of `commit`, made at `time`. With the time
/// of its own build, the app takes only a later build, so a broker cannot bring back an older
/// build with a known fault.
fn is_newer(build: &str, built: Option<u64>, commit: &str, time: Option<u64>) -> bool {
    build != "dev"
        && commit != build
        && match built {
            Some(built) => time.is_some_and(|time| time > built),
            None => false,
        }
}

const MAX_UPDATE: u64 = 64 * 1024 * 1024;
/// What the app says when the broker serves a build that it cannot install.
const TOO_LARGE: &str = "The build on the vault machine is larger than this app installs.";

/// The size of the build that the broker serves, when the app may read it. An update without a
/// size is not installed. A build larger than [`MAX_UPDATE`] is an error: a silence would show
/// as "up to date".
fn update_size(update: &serde_json::Value) -> Result<Option<u64>, String> {
    match update["size"].as_u64() {
        Some(size) if size > MAX_UPDATE => Err(TOO_LARGE.into()),
        Some(size) => Ok(Some(size)),
        None => Ok(None),
    }
}

/// The build the broker serves, when this app may install it.
struct Update {
    commit: String,
    sha256: String,
    size: u64,
}

async fn available(connection: &Connection, build: &str, built: Option<u64>) -> Result<Option<Update>, String> {
    if build == "dev" {
        return Ok(None);
    }
    let info = call_within(ANSWER_LIMIT, connection, &Request::UpdateInfo).await?;
    let update = &info["update"];
    let (Some(commit), Some(sha256)) = (update["commit"].as_str(), update["sha256"].as_str()) else {
        return Ok(None);
    };
    if !is_newer(build, built, commit, update["time"].as_u64()) {
        return Ok(None);
    }
    let Some(size) = update_size(update)? else { return Ok(None) };
    Ok(Some(Update { commit: commit.to_owned(), sha256: sha256.to_owned(), size }))
}

/// Downloads the build, checks it, and gives it to the app to install. The app reads the size
/// that the broker gave plus one byte, so a broker cannot send more.
async fn install_update(connection: &Connection, update: &Update, install: &Install) -> Result<(), String> {
    let limit = usize::try_from(update.size).unwrap_or(usize::MAX).saturating_add(1);
    let bytes = tokio::time::timeout(DOWNLOAD_LIMIT, fetch(connection, &Request::UpdateDownload, limit))
        .await
        .map_err(|_| NO_ANSWER.to_owned())??;
    if bytes.len() as u64 != update.size {
        return Err("The download does not have the size that the vault gave.".into());
    }
    use sha2::Digest as _;
    let digest: String = sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if !digest.eq_ignore_ascii_case(&update.sha256) {
        return Err("The download does not match its checksum.".into());
    }
    install(&bytes)
}

async fn load_history(connection: &Connection) -> Result<Vec<HistoryEntry>, String> {
    let answer = call_within(ANSWER_LIMIT, connection, &Request::History { limit: 200 }).await?;
    serde_json::from_value(answer["entries"].clone()).map_err(|e| e.to_string())
}

/// Removes the device key and the saved broker from `dir`, then tells the broker to remove this
/// device from its list, if it answers within `wait`. For an uninstall: the files go first, so
/// that a broker that does not answer leaves no key behind. True when the broker removed the
/// device.
pub fn forget_device(dir: &Path, wait: Duration) -> bool {
    let config = load_config(dir);
    let key = fs::read(dir.join("device.key")).ok().and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok());
    let _ = fs::remove_file(dir.join("device.key"));
    let _ = forget_config(dir);
    let (Some(config), Some(key)) = (config, key) else { return false };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return false };
    runtime.block_on(async {
        let unpair = async {
            let endpoint = bind(dir, Some(key), false).await?;
            let conn = connect(&endpoint, config.broker, None).await?;
            let told = call(&conn, &Request::Unpair).await.is_ok();
            conn.close(0u32.into(), b"unpaired");
            Ok::<bool, String>(told)
        };
        matches!(tokio::time::timeout(wait, unpair).await, Ok(Ok(true)))
    })
}
