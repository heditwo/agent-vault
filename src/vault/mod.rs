//! The Bitwarden vault, in this process. The broker logs in to the server, keeps the encrypted
//! items from the last sync on disk, and keeps the keys in memory only while the vault is
//! unlocked. It decrypts an item only for the request that asks for it.
//!
//! | Part | Contents |
//! | --- | --- |
//! | `store` | The files in the data directory, and their format. |
//! | `server` | The Bitwarden server. |
//! | `items` | Keys, decryption, and one-time codes. |
//! | `limit` | The limit on wrong master passwords. |

mod items;
mod limit;
mod server;
mod store;

use std::{
    future::Future,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use rbw::{api::TwoFactorProviderType, error::Error as RbwError, locked};
use serde::Deserialize;
use serde_json::{Value, json};

pub use self::items::{Entry, totp};
use self::{
    items::Unlocked,
    limit::Limit,
    server::{LoginRefusal, RequestError, Server},
    store::{Account, Cache, Session, Store},
};
use crate::{app::App, fill::Website, log, reply::Reply, site::Site};

pub use self::server::DEFAULT_SERVER;

/// The server URL as the vault stores it. A login compares against it before it sends a request.
pub fn normalize_server(server: &str) -> Result<String, String> {
    server::normalize(server)
}

/// True when two server texts name the same server. See `server::same_server`.
pub fn same_server(one: &str, other: &str) -> bool {
    server::same_server(one, other)
}

/// Longer passwords do not fit in the locked memory that rbw keeps them in.
const MAX_PASSWORD_BYTES: usize = 1024;
const PERIODIC_SYNC: Duration = Duration::from_secs(15 * 60);
/// The time that the server has to answer a login, a registration or an email code. These
/// requests hold the locks of the vault, and a server that never answers would hold them for
/// ever.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);
/// A large vault on a slow connection needs longer than a login.
const SYNC_TIMEOUT: Duration = Duration::from_secs(120);
/// Bitwarden apps ask for the master password again before they show such an item. The broker
/// has no terminal to ask in, and the person's approval on the phone is not the master
/// password, so the broker never releases it.
pub const NEEDS_MASTER_PASSWORD: &str = "This item needs the master password each time. Agents cannot use it.";
const LOG_IN_AGAIN: &str = "The server no longer accepts the saved login. Run 'agent-vault login' again.";

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Login,
    Card,
    Identity,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Login => "login",
            Kind::Card => "card",
            Kind::Identity => "identity",
        }
    }
}

pub enum LookupError {
    Locked,
    /// The item has "master password re-prompt" on.
    NeedsMasterPassword,
    NoLogin,
    SeveralLogins,
    NoneNamed {
        kind: Kind,
        available: Vec<Value>,
    },
    SeveralNamed {
        kind: Kind,
        available: Vec<Value>,
    },
    Unreadable(String),
}

impl From<LookupError> for Reply {
    fn from(error: LookupError) -> Reply {
        match error {
            LookupError::Locked => Reply::vault_locked(),
            LookupError::NeedsMasterPassword => Reply::error(StatusCode::FORBIDDEN, NEEDS_MASTER_PASSWORD),
            LookupError::NoLogin => Reply::error(StatusCode::NOT_FOUND, "No entry matches this site."),
            LookupError::SeveralLogins => Reply::error(
                StatusCode::CONFLICT,
                "Several entries match this site. Send the 'user' field to select one.",
            ),
            LookupError::NoneNamed { kind, available } => Reply::new(
                StatusCode::NOT_FOUND,
                json!({ "error": format!("No {} item has this name.", kind.as_str()), "available": available }),
            ),
            LookupError::SeveralNamed { kind, available } => Reply::new(
                StatusCode::CONFLICT,
                json!({ "error": format!("Several {} items match. Send 'name' with one of these.", kind.as_str()), "available": available }),
            ),
            LookupError::Unreadable(message) => Reply::error(StatusCode::BAD_GATEWAY, &message),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VaultState {
    /// No Bitwarden account is set up.
    LoggedOut,
    /// The account is set up, and the keys are not in memory.
    Locked,
    Unlocked,
}

impl VaultState {
    pub fn as_str(self) -> &'static str {
        match self {
            VaultState::LoggedOut => "logged_out",
            VaultState::Locked => "locked",
            VaultState::Unlocked => "unlocked",
        }
    }
}

/// How a login ended. A lock that came during the login saved the login and left the vault
/// locked: the keys are not in memory, and the person unlocks with the master password.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoginOutcome {
    Unlocked,
    Locked,
}

pub enum UnlockError {
    NotLoggedIn,
    WrongPassword,
    /// Too many wrong passwords. All ways to unlock share this limit.
    TooManyAttempts {
        retry_in: Duration,
    },
    Failed(String),
}

impl UnlockError {
    /// The text for the person who typed the password.
    pub fn message(&self) -> String {
        match self {
            UnlockError::NotLoggedIn => "No Bitwarden account is set up. Run 'agent-vault login'.".into(),
            UnlockError::WrongPassword => "The master password is wrong.".into(),
            UnlockError::TooManyAttempts { retry_in } => {
                format!("Too many wrong passwords. Try again in {} seconds.", retry_in.as_secs().max(1))
            }
            UnlockError::Failed(reason) => format!("The vault did not unlock: {reason}"),
        }
    }
}

/// The two-step login methods that a person can complete from a terminal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TwoFactor {
    Authenticator,
    Email,
}

impl TwoFactor {
    pub fn as_str(self) -> &'static str {
        match self {
            TwoFactor::Authenticator => "authenticator",
            TwoFactor::Email => "email",
        }
    }

    pub fn parse(name: &str) -> Option<TwoFactor> {
        [TwoFactor::Authenticator, TwoFactor::Email].into_iter().find(|method| method.as_str() == name)
    }

    fn provider(self) -> TwoFactorProviderType {
        match self {
            TwoFactor::Authenticator => TwoFactorProviderType::Authenticator,
            TwoFactor::Email => TwoFactorProviderType::Email,
        }
    }
}

pub enum LoginError {
    BadRequest(String),
    /// The server refused the email address or the master password. The text is the server's.
    WrongPassword(String),
    /// The server wants a code from this method. Send the login again with the code.
    TwoFactorRequired(TwoFactor),
    WrongCode,
    TwoFactorUnsupported,
    /// Bitwarden's cloud does not know this device, and sent a code by email to the person. Send
    /// the login again with that code.
    NewDeviceCodeRequired,
    WrongNewDeviceCode,
    /// Bitwarden's cloud does not know this device. A personal API key registers it.
    RegistrationRequired,
    WrongApiKey,
    Failed(String),
}

impl LoginError {
    pub fn message(&self) -> String {
        match self {
            LoginError::BadRequest(message) | LoginError::Failed(message) => message.clone(),
            LoginError::WrongPassword(reason) => format!("The server refused the login: {reason}"),
            LoginError::TwoFactorRequired(TwoFactor::Authenticator) => {
                "Send the 6-digit code from the authenticator app.".into()
            }
            LoginError::TwoFactorRequired(TwoFactor::Email) => "Send the code that the server sent by email.".into(),
            LoginError::WrongCode => "The server refused the two-step login code.".into(),
            LoginError::NewDeviceCodeRequired => "The server does not know this device. It sent a verification code to your email address. Send that code.".into(),
            LoginError::WrongNewDeviceCode => "The server refused the verification code from the email.".into(),
            LoginError::TwoFactorUnsupported => "This account uses a two-step login method that agent-vault cannot use. Turn on an authenticator app or email codes for the account.".into(),
            LoginError::RegistrationRequired => "The server does not know this device yet. Register it with the account's personal API key (web vault: Settings, Security, Keys, View API key), then log in again.".into(),
            LoginError::WrongApiKey => "The server refused the API key.".into(),
        }
    }
}

fn locked_password(text: &str) -> Option<locked::Password> {
    (text.len() <= MAX_PASSWORD_BYTES).then(|| {
        let mut bytes = locked::Vec::new();
        bytes.extend(text.bytes());
        locked::Password::new(bytes)
    })
}

/// Where the key derivation settings came from: the prelogin answer of the server at a login,
/// or `session.json` at an unlock.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KdfSource {
    Server,
    Saved,
}

/// The key derivation settings come from the server, before any authentication. A false server
/// can send low values, which make the master password cheap to guess, so the minimums are the
/// ones that the official Bitwarden clients accept. rbw unwraps the Argon2 settings and
/// multiplies the memory, so a value that it cannot use must not reach it. The maximums are
/// Bitwarden's own: larger values only make the broker wait or run out of memory.
fn check_kdf(
    source: KdfSource,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
) -> Result<(), String> {
    let saved = || {
        "The saved login has key derivation settings that Bitwarden does not allow. Run 'agent-vault logout', then log in again. If the account has a value that Bitwarden does not allow, raise it in the Bitwarden web vault first.".to_owned()
    };
    let low = || match source {
        KdfSource::Server => {
            "The server sent key derivation settings below the minimum of Bitwarden. The vault stays closed.".to_owned()
        }
        KdfSource::Saved => saved(),
    };
    let high = || match source {
        KdfSource::Server => {
            "The server sent key derivation settings above the maximum of Bitwarden. The vault stays closed.".to_owned()
        }
        KdfSource::Saved => saved(),
    };
    match kdf {
        rbw::api::KdfType::Pbkdf2 => {
            if iterations < 5_000 {
                return Err(low());
            }
            if iterations > 2_000_000 {
                return Err(high());
            }
        }
        rbw::api::KdfType::Argon2id => {
            let memory = memory.ok_or_else(low)?;
            let parallelism = parallelism.ok_or_else(low)?;
            if iterations < 2 || memory < 16 || parallelism < 1 {
                return Err(low());
            }
            if iterations > 10 || memory > 1024 || parallelism > 16 {
                return Err(high());
            }
        }
    }
    Ok(())
}

fn open_keys(
    email: &str,
    password: &locked::Password,
    session: &Session,
    cache: &Cache,
) -> rbw::error::Result<Unlocked> {
    let identity = rbw::identity::Identity::new(
        email,
        password,
        session.kdf,
        session.iterations,
        session.memory,
        session.parallelism,
    )?;
    Unlocked::open(&identity.keys, &session.protected_key, &cache.protected_private_key, &cache.org_keys)
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(work).await.map_err(|_| "The key derivation stopped.".to_owned())
}

/// `None` when the server did not answer in time.
async fn within<T>(timeout: Duration, request: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(timeout, request).await.ok()
}

/// A request that the server answered with a refusal of the access token is tried one more time
/// with a new access token. The second answer is final, so a server that refuses every token
/// cannot keep the broker in a loop.
async fn retry_after_refusal<T, F, Fut>(first: Result<T, RequestError>, again: F) -> Result<T, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, RequestError>>,
{
    let answer = match first {
        Err(RequestError::Unauthorized) => again().await,
        answer => answer,
    };
    answer.map_err(|e| match e {
        RequestError::Unauthorized => "The server refused the access token.".to_owned(),
        RequestError::Failed(message) => message,
    })
}

/// The keys that a login keeps. A lock that came during the login leaves the vault locked, so
/// that the login cannot unlock the vault after the person locked it.
fn kept_keys(keys: Unlocked, locks_at_start: u64, locks_now: u64) -> Option<Unlocked> {
    (locks_at_start == locks_now).then_some(keys)
}

#[derive(Default)]
struct State {
    account: Option<Account>,
    session: Option<Session>,
    cache: Option<Arc<Cache>>,
    keys: Option<Arc<Unlocked>>,
    access_token: Option<String>,
    /// The server refused the refresh token. Only a new login helps.
    login_refused: bool,
    limit: Limit,
    /// Goes up at each lock, at each login and at each sync that replaces the vault key. An
    /// unlock that started before that must not put its keys in memory.
    generation: u64,
    /// Goes up at each lock, at each logout and at each sync that replaces the vault key. A
    /// login does not change it: a login that a lock cut stays locked.
    locks: u64,
}

/// A login as the broker saw it when a change started.
pub struct Seen<'a> {
    pub password: Option<&'a str>,
    pub notes: Option<&'a str>,
    pub totp: Option<&'a str>,
}

/// The parts of a login that a change sets. `None` keeps a part as it is.
pub struct Edit<'a> {
    pub password: Option<&'a str>,
    pub totp: Option<&'a str>,
}

pub struct Vault {
    store: Store,
    /// The same for each request to the server, from the first start of the broker.
    device_id: String,
    http: reqwest::Client,
    state: Mutex<State>,
    /// Goes up each time the vault's state changes: a login, an unlock, a lock, and a sync that
    /// locks the vault. The broker shows the new state to the paired desktops at once.
    changed: tokio::sync::watch::Sender<u64>,
    /// One login or unlock at a time, so that the limit counts each attempt.
    unlocking: tokio::sync::Mutex<()>,
    syncing: tokio::sync::Mutex<()>,
    /// Runs each time the keys leave memory, by any path.
    on_lock: Box<dyn Fn() + Send + Sync>,
    /// The tests shorten these, to reach the timeout of a server that never answers.
    login_timeout: Duration,
    sync_timeout: Duration,
}

impl Vault {
    /// Reads the files of an earlier run. The vault starts locked.
    pub fn new(dir: PathBuf, on_lock: impl Fn() + Send + Sync + 'static) -> Self {
        let store = Store::new(dir);
        let account: Option<Account> = store.load(store::ACCOUNT);
        let device_id = store.device_id(account.as_ref().map(|account| account.device_id.as_str()));
        let state = State {
            account,
            session: store.load(store::SESSION),
            cache: store.load(store::CACHE).map(Arc::new),
            ..State::default()
        };
        Vault {
            store,
            device_id,
            http: server::http_client(),
            state: Mutex::new(state),
            changed: tokio::sync::watch::Sender::new(0),
            unlocking: tokio::sync::Mutex::default(),
            syncing: tokio::sync::Mutex::default(),
            on_lock: Box::new(on_lock),
            login_timeout: LOGIN_TIMEOUT,
            sync_timeout: SYNC_TIMEOUT,
        }
    }

    fn state_now(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Call with the state locked, so that no request sees the vault unlocked again before the
    /// approvals are gone.
    fn locked(&self) {
        (self.on_lock)();
        self.state_changed();
    }

    fn state_changed(&self) {
        self.changed.send_modify(|count| *count += 1);
    }

    /// Completes each time the state of the vault changes.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub async fn is_unlocked(&self) -> bool {
        self.state().await == VaultState::Unlocked
    }

    pub async fn state(&self) -> VaultState {
        let state = self.state_now();
        match (&state.keys, &state.account, &state.session) {
            (Some(_), _, _) => VaultState::Unlocked,
            (None, Some(_), Some(_)) => VaultState::Locked,
            _ => VaultState::LoggedOut,
        }
    }

    /// The server and the email address of the account, when one is set up.
    pub fn account(&self) -> Option<(String, String)> {
        let state = self.state_now();
        state
            .session
            .as_ref()
            .and(state.account.as_ref())
            .map(|account| (account.server.clone(), account.email.clone()))
    }

    /// True when the server refused the saved login. The vault still works from its copy of the
    /// items until a new login.
    pub fn login_refused(&self) -> bool {
        self.state_now().login_refused
    }

    fn logged_in(&self) -> Option<(Account, Session)> {
        let state = self.state_now();
        Some((state.account.clone()?, state.session.clone()?))
    }

    fn unlocked(&self) -> Option<(Arc<Unlocked>, Arc<Cache>)> {
        let state = self.state_now();
        Some((state.keys.clone()?, state.cache.clone()?))
    }

    /// Opens the keys with the master password. Each wrong password counts against the limit,
    /// on every path that checks one.
    async fn open_with(&self, master_password: &str) -> Result<Unlocked, UnlockError> {
        let (account, session, cache) = {
            let state = self.state_now();
            state.limit.check(Instant::now()).map_err(|retry_in| UnlockError::TooManyAttempts { retry_in })?;
            let (Some(account), Some(session)) = (state.account.clone(), state.session.clone()) else {
                return Err(UnlockError::NotLoggedIn);
            };
            let cache = state.cache.clone().ok_or_else(|| {
                UnlockError::Failed("there are no items from the server. Run 'agent-vault login' again.".into())
            })?;
            (account, session, cache)
        };
        check_kdf(KdfSource::Saved, session.kdf, session.iterations, session.memory, session.parallelism)
            .map_err(UnlockError::Failed)?;
        let password = locked_password(master_password);
        let opened = blocking(move || password.map(|password| open_keys(&account.email, &password, &session, &cache)))
            .await
            .map_err(UnlockError::Failed)?;

        let mut state = self.state_now();
        match opened {
            Some(Ok(keys)) => {
                state.limit.right_password();
                Ok(keys)
            }
            None | Some(Err(RbwError::IncorrectPassword { .. })) => {
                state.limit.wrong_password(Instant::now());
                log::event(json!({ "event": "unlock_refused" }));
                Err(UnlockError::WrongPassword)
            }
            Some(Err(e)) => Err(UnlockError::Failed(e.to_string())),
        }
    }

    /// Puts the keys in memory. The key derivation runs on another thread, so the broker
    /// answers other requests while it runs.
    pub async fn unlock(&self, master_password: &str) -> Result<(), UnlockError> {
        // Before the wait for the other unlock: a lock that comes after this moment must be
        // seen, also when it comes before the lock is held.
        let generation = self.state_now().generation;
        let _one_at_a_time = self.unlocking.lock().await;
        let keys = self.open_with(master_password).await?;
        let mut state = self.state_now();
        if state.generation != generation {
            return Err(UnlockError::Failed("it was locked while the unlock ran. Try again.".into()));
        }
        state.keys = Some(Arc::new(keys));
        log::event(json!({ "event": "unlocked" }));
        self.state_changed();
        Ok(())
    }

    /// Checks the master password and does not change the state of the vault. The control
    /// socket asks for it before it shows a password or pairs a device: any program of the
    /// person can reach that socket, and the master password is what such a program does not
    /// know.
    pub async fn check_password(&self, master_password: &str) -> Result<(), UnlockError> {
        let _one_at_a_time = self.unlocking.lock().await;
        self.open_with(master_password).await.map(drop)
    }

    /// Removes the keys from memory.
    pub async fn lock(&self) {
        let mut state = self.state_now();
        state.generation += 1;
        state.locks += 1;
        if state.keys.take().is_some() {
            log::event(json!({ "event": "locked" }));
            self.locked();
        }
    }

    /// Forgets the account, the login and the items. The next request needs a new login.
    pub async fn logout(&self) -> Result<(), String> {
        let _no_sync = self.syncing.lock().await;
        let _one_at_a_time = self.unlocking.lock().await;
        let mut failure = None;
        // The session goes first: a refresh token that stays is worse than an account file. A
        // failure leaves the account file, so the next start shows the account.
        for name in [store::SESSION, store::CACHE, store::ACCOUNT] {
            if let Err(e) = self.store.remove(name) {
                failure = Some(format!("The saved login could not be removed: {e}. The vault is locked."));
                break;
            }
        }
        let mut state = self.state_now();
        state.generation += 1;
        state.locks += 1;
        // A file that stays brings the account back at the next start. Keep the account in
        // memory and lock the vault, instead of claiming a logout that did not happen.
        if let Some(message) = failure {
            state.keys = None;
            log::event(json!({ "event": "locked", "why": "The saved login could not be removed." }));
            self.locked();
            return Err(message);
        }
        log::event(json!({ "event": "logged_out" }));
        state.account = None;
        state.session = None;
        state.cache = None;
        state.keys = None;
        state.access_token = None;
        state.login_refused = false;
        self.locked();
        Ok(())
    }

    /// Encrypts a value with the vault key, for a file that only the broker reads back.
    pub fn seal(&self, text: &str) -> Result<String, String> {
        let keys = self.state_now().keys.clone().ok_or("The vault is locked.")?;
        items::encrypt(&keys.vault, text)
    }

    /// Decrypts a value from `seal`.
    pub fn open_sealed(&self, sealed: &str) -> Result<String, String> {
        let keys = self.state_now().keys.clone().ok_or("The vault is locked.")?;
        items::decrypt(&keys.vault, sealed)
    }

    /// Logs in to the server, gets the items, and unlocks the vault. A login replaces the
    /// account and the items of an earlier login.
    pub async fn login(
        &self,
        server: &str,
        email: &str,
        master_password: &str,
        two_factor: Option<(TwoFactor, &str)>,
        new_device_code: Option<&str>,
    ) -> Result<LoginOutcome, LoginError> {
        let server = server::normalize(server).map_err(LoginError::BadRequest)?;
        let email = email.trim().to_owned();
        if email.is_empty() || email.chars().any(char::is_control) {
            return Err(LoginError::BadRequest("Send the email address of the Bitwarden account.".into()));
        }
        let Some(password) = locked_password(master_password) else {
            return Err(LoginError::BadRequest("The master password is too long.".into()));
        };
        // The sync lock first: a login that waits for a sync must not hold the unlock lock,
        // because each unlock and each password check waits for it.
        let _no_sync = self.syncing.lock().await;
        let _one_at_a_time = self.unlocking.lock().await;
        // A lock that comes after this moment must keep the vault locked: the login can take
        // seconds, and the person may lock in that time.
        let locks = self.state_now().locks;
        let device_id = self.device_id.clone();
        let client = Server::new(&server).client();
        let unreachable = |e: RbwError| LoginError::Failed(format!("The server did not answer as expected: {e}"));

        let (kdf, iterations, memory, parallelism) = within(self.login_timeout, client.prelogin(&email))
            .await
            .ok_or_else(|| LoginError::Failed("The server did not answer in time.".into()))?
            .map_err(unreachable)?;
        check_kdf(KdfSource::Server, kdf, iterations, memory, parallelism).map_err(LoginError::Failed)?;
        let identity = {
            let (email, password) = (email.clone(), password.clone());
            blocking(move || rbw::identity::Identity::new(&email, &password, kdf, iterations, memory, parallelism))
                .await
                .map_err(LoginError::Failed)?
                .map_err(|e| LoginError::Failed(format!("The key derivation failed: {e}")))?
        };
        let endpoint = Server::new(&server);
        let request = server::Login {
            email: &email,
            device_id: &device_id,
            password_hash: identity.master_password_hash.hash(),
            two_factor: two_factor.map(|(method, code)| (method.provider() as u32, code)),
            new_device_code,
        };
        let tokens = endpoint.login(&self.http, &request).await;
        drop(identity);
        let server::Tokens { access_token, refresh_token, protected_key } = match tokens {
            Ok(tokens) => tokens,
            Err(LoginRefusal::TwoFactor { .. }) if two_factor.is_some() => return Err(LoginError::WrongCode),
            Err(LoginRefusal::TwoFactor { providers, email_token }) => {
                if providers.contains(&(TwoFactorProviderType::Authenticator as u32)) {
                    return Err(LoginError::TwoFactorRequired(TwoFactor::Authenticator));
                }
                if !providers.contains(&(TwoFactorProviderType::Email as u32)) {
                    return Err(LoginError::TwoFactorUnsupported);
                }
                // Without this token the server sends the email itself, as rbw expects.
                if let Some(token) = email_token {
                    within(self.login_timeout, client.send_email_login(&email, &device_id, &token))
                        .await
                        .ok_or_else(|| LoginError::Failed("The server did not answer in time.".into()))?
                        .map_err(unreachable)?;
                }
                return Err(LoginError::TwoFactorRequired(TwoFactor::Email));
            }
            Err(LoginRefusal::NewDeviceCode) => return Err(LoginError::NewDeviceCodeRequired),
            Err(LoginRefusal::WrongNewDeviceCode) => return Err(LoginError::WrongNewDeviceCode),
            Err(LoginRefusal::Registration) => return Err(LoginError::RegistrationRequired),
            Err(LoginRefusal::WrongPassword(message)) if two_factor.is_some() && message.contains("TOTP") => {
                return Err(LoginError::WrongCode);
            }
            Err(LoginRefusal::WrongPassword(message)) => return Err(LoginError::WrongPassword(message)),
            Err(LoginRefusal::Other(message)) => return Err(LoginError::Failed(message)),
        };

        let synced = within(self.sync_timeout, client.sync(&access_token))
            .await
            .ok_or_else(|| LoginError::Failed("The server did not answer in time.".into()))?;
        let (_, protected_private_key, org_keys, entries) = synced.map_err(unreachable)?;
        let account = Account { server, email, device_id };
        let session = Session { refresh_token, kdf, iterations, memory, parallelism, protected_key };
        let cache = Arc::new(Cache { protected_private_key, org_keys, entries });
        let keys = {
            let (email, session, cache) = (account.email.clone(), session.clone(), cache.clone());
            blocking(move || open_keys(&email, &password, &session, &cache))
                .await
                .map_err(LoginError::Failed)?
                .map_err(|e| LoginError::Failed(format!("The vault key does not decrypt: {e}")))?
        };
        let saved = self
            .store
            .save(store::ACCOUNT, &account)
            .and_then(|()| self.store.save(store::SESSION, &session))
            .and_then(|()| self.store.save(store::CACHE, &*cache));
        saved.map_err(|e| LoginError::Failed(format!("Cannot save the login: {e}")))?;

        let mut state = self.state_now();
        let keys = kept_keys(keys, locks, state.locks);
        log::event(json!({ "event": "logged_in", "server": account.server, "items": cache.entries.len() }));
        let replaced = state.keys.is_some();
        let outcome = if keys.is_some() { LoginOutcome::Unlocked } else { LoginOutcome::Locked };
        state.account = Some(account);
        state.session = Some(session);
        state.cache = Some(cache);
        state.keys = keys.map(Arc::new);
        state.access_token = Some(access_token);
        state.login_refused = false;
        state.limit = Limit::default();
        state.generation += 1;
        if replaced {
            self.locked();
        } else {
            self.state_changed();
        }
        Ok(outcome)
    }

    /// Registers this device with the server, which Bitwarden's cloud asks for before the
    /// first login.
    pub async fn register(
        &self,
        server: &str,
        email: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<(), LoginError> {
        let server = server::normalize(server).map_err(LoginError::BadRequest)?;
        let email = email.trim().to_owned();
        let secret = |text: &str| locked_password(text.trim()).filter(|_| !text.trim().is_empty());
        let (Some(id), Some(secret)) = (secret(client_id), secret(client_secret)) else {
            return Err(LoginError::BadRequest("Send 'client_id' and 'client_secret' of the API key.".into()));
        };
        let _one_at_a_time = self.unlocking.lock().await;
        let registered = within(
            self.login_timeout,
            Server::new(&server).client().register(&email, &self.device_id, &locked::ApiKey::new(id, secret)),
        )
        .await
        .ok_or_else(|| LoginError::Failed("The server did not answer in time.".into()))?;
        registered.map_err(|e| match e {
            RbwError::IncorrectApiKey => LoginError::WrongApiKey,
            e => LoginError::Failed(format!("The server did not register the device: {e}")),
        })
    }

    async fn access_token(&self, server: &Server, session: &Session, renew: bool) -> Result<String, String> {
        if !renew && let Some(token) = self.state_now().access_token.clone() {
            return Ok(token);
        }
        match server.refresh(&self.http, &session.refresh_token).await {
            Ok(token) => {
                let mut state = self.state_now();
                state.access_token = Some(token.clone());
                state.login_refused = false;
                Ok(token)
            }
            Err(RequestError::Unauthorized) => {
                let mut state = self.state_now();
                if !state.login_refused {
                    log::event(json!({ "event": "login_refused", "hint": "Run 'agent-vault login'." }));
                    state.login_refused = true;
                    self.state_changed();
                }
                Err(LOG_IN_AGAIN.into())
            }
            Err(RequestError::Failed(message)) => Err(message),
        }
    }

    /// Gets the items from the server and replaces the copy on disk. A failure goes to the log,
    /// and the vault continues with the items that it has.
    pub async fn sync(&self) {
        if let Err(error) = self.try_sync().await {
            log::event(json!({ "event": "sync_failed", "error": error }));
        }
    }

    pub async fn try_sync(&self) -> Result<(), String> {
        let _one_at_a_time = self.syncing.lock().await;
        let (account, mut session) = self.logged_in().ok_or("No Bitwarden account is set up.")?;
        let server = Server::new(&account.server);
        let client = server.client();
        let token = self.access_token(&server, &session, false).await?;
        let first = within(self.sync_timeout, client.sync(&token)).await.ok_or("The server did not answer in time.")?;
        let synced = match first {
            Err(RbwError::RequestUnauthorized) => {
                let token = self.access_token(&server, &session, true).await?;
                within(self.sync_timeout, client.sync(&token)).await.ok_or("The server did not answer in time.")?
            }
            synced => synced,
        };
        let (protected_key, protected_private_key, org_keys, entries) =
            synced.map_err(|e| format!("The sync failed: {e}"))?;
        let cache = Cache { protected_private_key, org_keys, entries };
        self.store.save(store::CACHE, &cache).map_err(|e| format!("Cannot save the items: {e}"))?;
        let rotated = protected_key != session.protected_key;
        if rotated {
            session.protected_key = protected_key;
            self.store.save(store::SESSION, &session).map_err(|e| format!("Cannot save the session: {e}"))?;
        }

        let mut state = self.state_now();
        log::event(json!({ "event": "synced", "items": cache.entries.len() }));
        if let Some(keys) = state.keys.as_mut().filter(|keys| keys.lacks_organizations(&cache.org_keys))
            && let Err(e) = Arc::make_mut(keys).add_organizations(&cache.org_keys)
        {
            log::event(json!({ "event": "organization_key_failed", "error": e.to_string() }));
        }
        state.cache = Some(Arc::new(cache));
        if rotated {
            // The keys in memory do not open the items of a new vault key.
            state.generation += 1;
            state.locks += 1;
            state.keys = None;
            state.session = Some(session);
            log::event(json!({ "event": "locked", "why": "The account has a new encryption key." }));
            self.locked();
        }
        Ok(())
    }

    /// The login for a site: one of its saved websites must be the site or a parent domain of
    /// it, and with `user`, its username must be `user`.
    pub async fn find_login(&self, site: &Site, user: Option<&str>) -> Result<Entry, LookupError> {
        let (keys, cache) = self.unlocked().ok_or(LookupError::Locked)?;
        let mut found = None;
        for entry in &cache.entries {
            let rbw::db::EntryData::Login { username, uris, .. } = &entry.data else { continue };
            let Ok(key) = keys.key_of(entry) else { continue };
            let covers = uris.iter().any(|uri| {
                uri.match_type != Some(rbw::api::UriMatchType::Never)
                    && items::decrypt(&key, &uri.uri).is_ok_and(|saved| site.is_covered_by(&saved, uri.match_type))
            });
            let user_matches = || {
                user.is_none_or(|user| {
                    items::decrypt_optional(&key, username.as_deref()).is_ok_and(|saved| saved.as_deref() == Some(user))
                })
            };
            if covers && user_matches() {
                if found.is_some() {
                    return Err(LookupError::SeveralLogins);
                }
                found = Some(entry);
            }
        }
        let found = found.ok_or(LookupError::NoLogin)?;
        if found.master_password_reprompt() {
            return Err(LookupError::NeedsMasterPassword);
        }
        Entry::open(&keys, found).map_err(LookupError::Unreadable)
    }

    /// The websites saved in a login, for the origin check of a fill. A website with the match
    /// type Never covers nothing, so it is not in the list.
    pub async fn login_websites(&self, id: &str) -> Vec<Website> {
        let Some((keys, cache)) = self.unlocked() else {
            return Vec::new();
        };
        let Some(entry) = cache.entries.iter().find(|entry| entry.id == id) else {
            return Vec::new();
        };
        let rbw::db::EntryData::Login { uris, .. } = &entry.data else {
            return Vec::new();
        };
        let Ok(key) = keys.key_of(entry) else {
            return Vec::new();
        };
        uris.iter()
            .filter(|uri| uri.match_type != Some(rbw::api::UriMatchType::Never))
            .filter_map(|uri| {
                let saved = items::decrypt(&key, &uri.uri).ok()?;
                Some(Website { uri: saved, match_type: uri.match_type })
            })
            .collect()
    }

    /// A card or an identity by name. Without a name, the only item of that kind.
    pub async fn find_named(&self, kind: Kind, name: Option<&str>) -> Result<Entry, LookupError> {
        let (keys, cache) = self.unlocked().ok_or(LookupError::Locked)?;
        let wanted = name.map(str::to_lowercase);
        let mut available = Vec::new();
        let mut matches = Vec::new();
        for entry in cache.entries.iter().filter(|entry| items::kind_of(&entry.data) == Some(kind)) {
            let Ok(item_name) = keys.key_of(entry).and_then(|key| items::decrypt(&key, &entry.name)) else {
                continue;
            };
            if wanted.as_deref().is_none_or(|wanted| item_name.to_lowercase() == wanted) {
                matches.push(entry);
            }
            if !entry.master_password_reprompt() {
                available.push(Value::from(item_name));
            }
        }
        match matches.as_slice() {
            [only] if only.master_password_reprompt() => Err(LookupError::NeedsMasterPassword),
            [only] => Entry::open(&keys, only).map_err(LookupError::Unreadable),
            [] => Err(LookupError::NoneNamed { kind, available }),
            _ => Err(LookupError::SeveralNamed { kind, available }),
        }
    }

    pub async fn get(&self, id: &str) -> Option<Entry> {
        let (keys, cache) = self.unlocked()?;
        let entry = cache.entries.iter().find(|entry| entry.id == id && items::kind_of(&entry.data).is_some())?;
        Entry::open(&keys, entry).ok()
    }

    pub async fn one_time_code(&self, id: &str) -> Option<String> {
        let entry = self.get(id).await?;
        if entry.needs_master_password() {
            return None;
        }
        let secret = entry.field("totp")?.to_owned();
        items::one_time_code(&secret)
            .inspect_err(|error| log::event(json!({ "event": "code_failed", "error": error })))
            .ok()
    }

    pub fn generate_password(&self, length: u32, symbols: bool) -> String {
        let kind = if symbols { rbw::pwgen::Type::AllChars } else { rbw::pwgen::Type::NoSymbols };
        rbw::pwgen::pwgen(kind, length as usize)
    }

    /// Saves a new password or TOTP key for a login, only if the item on the server still has
    /// what the broker saw at the request. All other parts of the item stay as they are, and the
    /// old password goes to the front of the item's password history.
    pub async fn update_login(&self, id: &str, seen: &Seen<'_>, edit: &Edit<'_>) -> Result<(), String> {
        let (account, session) = self.logged_in().ok_or("No Bitwarden account is set up.")?;
        let server = Server::new(&account.server);
        let token = self.access_token(&server, &session, false).await?;
        let cipher = retry_after_refusal(server.get_cipher(&self.http, &token, id).await, || async {
            let token = self.access_token(&server, &session, true).await.map_err(RequestError::Failed)?;
            server.get_cipher(&self.http, &token, id).await
        })
        .await?;

        if cipher["reprompt"].as_u64().is_some_and(|reprompt| reprompt != 0) {
            return Err(NEEDS_MASTER_PASSWORD.into());
        }
        let request = {
            let (keys, _) = self.unlocked().ok_or("The vault is locked.")?;
            let key = keys.item_key(cipher["organizationId"].as_str(), cipher["key"].as_str())?;
            let saved_password = cipher["login"]["password"].as_str();
            let current = items::decrypt_optional(&key, saved_password)?;
            let current_notes = items::decrypt_optional(&key, cipher["notes"].as_str())?;
            let current_totp = items::decrypt_optional(&key, cipher["login"]["totp"].as_str())?;
            if !cipher["login"].is_object()
                || current.as_deref() != seen.password
                || current_notes.as_deref() != seen.notes
                || (edit.totp.is_some() && current_totp.as_deref() != seen.totp)
            {
                return Err("The item changed in the vault after the request.".into());
            }
            let mut request = server::edit_request(&cipher);
            if let Some(new_password) = edit.password {
                let now = humantime::format_rfc3339_millis(std::time::SystemTime::now()).to_string();
                request["login"]["password"] = items::encrypt(&key, new_password)?.into();
                request["login"]["passwordRevisionDate"] = now.clone().into();
                if let (Some(saved), true) = (saved_password, current.is_some_and(|old| !old.is_empty())) {
                    let mut history = request["passwordHistory"].as_array().cloned().unwrap_or_default();
                    history.insert(0, json!({ "lastUsedDate": now, "password": saved }));
                    request["passwordHistory"] = history.into();
                }
            }
            if let Some(totp) = edit.totp {
                request["login"]["totp"] = items::encrypt(&key, totp)?.into();
            }
            request
        };
        let token = self.access_token(&server, &session, false).await?;
        retry_after_refusal(server.put_cipher(&self.http, &token, id, &request).await, || async {
            let token = self.access_token(&server, &session, true).await.map_err(RequestError::Failed)?;
            server.put_cipher(&self.http, &token, id, &request).await
        })
        .await
    }

    pub async fn add_login(
        &self,
        name: &str,
        user: &str,
        website: &str,
        password: &str,
        totp: Option<&str>,
    ) -> Result<(), String> {
        let (account, session) = self.logged_in().ok_or("No Bitwarden account is set up.")?;
        let (name, data) = {
            let (keys, _) = self.unlocked().ok_or("The vault is locked.")?;
            let encrypt = |text: &str| items::encrypt(&keys.vault, text);
            let data = rbw::db::EntryData::Login {
                username: Some(encrypt(user)?),
                password: Some(encrypt(password)?),
                totp: totp.map(encrypt).transpose()?,
                uris: vec![rbw::db::Uri { uri: encrypt(website)?, match_type: None }],
            };
            (encrypt(name)?, data)
        };
        let server = Server::new(&account.server);
        let add = |token: String| {
            let (client, name, data) = (Server::new(&account.server).client(), name.clone(), data.clone());
            // rbw's client makes this request with a blocking HTTP client.
            blocking(move || client.add(&token, &name, &data, None, None))
        };
        let token = self.access_token(&server, &session, false).await?;
        let added = match add(token).await? {
            Err(RbwError::RequestUnauthorized) => add(self.access_token(&server, &session, true).await?).await?,
            added => added,
        };
        added.map_err(|e| format!("The server did not save the login: {e}"))
    }
}

/// Tells the paired desktops each time the state of the vault changes, whatever changed it.
pub async fn announce_changes(app: Arc<App>) {
    let mut changes = app.vault.changes();
    while changes.changed().await.is_ok() {
        app.devices.announce();
    }
}

/// Gets the items from the server at intervals, as the Bitwarden apps do, so that a login that
/// the person saves elsewhere reaches the broker.
pub async fn sync_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(PERIODIC_SYNC);
    tick.tick().await;
    loop {
        tick.tick().await;
        if app.vault.state().await != VaultState::LoggedOut {
            app.vault.sync().await;
        }
    }
}
