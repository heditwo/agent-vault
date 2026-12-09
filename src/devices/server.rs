//! The iroh endpoint that the desktop apps connect to. iroh proves the key of each device, and
//! every request except pairing needs a key that is in the list of paired devices.

use std::{
    fmt, fs, io,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use agent_vault_protocol::{ALPN, MAX_MESSAGE, NOT_PAIRED, Request, wipe};
use iroh::{
    Endpoint, EndpointId, SecretKey,
    endpoint::{Connection, QuicTransportConfig, VarInt, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::{
    Devices,
    paired::{self, BAD_TICKET, Device},
    passkeys::ApprovalError,
    updates,
};
use crate::{app::App, files, log, vault::UnlockError};

const MAX_LONG_POLL: Duration = Duration::from_secs(55);
const MAX_HISTORY: usize = 500;
/// The most bytes of open requests or history entries in one answer. The apps read at most
/// `MAX_MESSAGE`, and the rest of the answer is small.
const MAX_LIST_BYTES: usize = MAX_MESSAGE / 2;
/// A request is one small JSON object. A peer that sends it slower than this is not the app.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest request that the broker reads. The largest real one is a passkey registration
/// with its certificates, some kilobytes.
const MAX_REQUEST: usize = 64 * 1024;
/// A real client holds one connection for a long poll and the commands.
const PAIRED_CONNECTIONS: usize = 16;
/// A peer that is not paired must not take the places of the person's apps.
const UNPAIRED_CONNECTIONS: usize = 4;
const TOO_MANY_CONNECTIONS: &[u8] = b"Too many connections.";

const ANSWERED: &str = "This request was already answered or expired.";

enum Body {
    Json(Value),
    /// The desktop build, as raw bytes.
    Build(Vec<u8>),
}

type Outcome = Result<Body, String>;

fn done(body: Value) -> Outcome {
    Ok(Body::Json(body))
}

/// The first entries whose JSON fits in `MAX_LIST_BYTES`. An answer that is too large fails
/// in the app, so a flood of large entries must not hide all of them.
fn that_fit<T: Serialize>(entries: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut used = 0;
    entries
        .into_iter()
        .map_while(|entry| {
            used += serde_json::to_vec(&entry).map_or(usize::MAX, |bytes| bytes.len()).saturating_add(1);
            (used <= MAX_LIST_BYTES).then_some(entry)
        })
        .collect()
}

fn paired_device(devices: &Devices, device: EndpointId) -> Result<Device, String> {
    devices.paired.find(device).ok_or_else(|| NOT_PAIRED.to_owned())
}

/// Gives a paired device's answer to an open request.
fn answer(devices: &Devices, device: &Device, request: &str, status: &str, method: Option<&str>) -> Outcome {
    if !devices.open.answer(request, status, &device.name) {
        return Err(ANSWERED.into());
    }
    devices.announce();
    let mut line = json!({ "event": "device_decision", "device": device.name, "item": request, "status": status });
    if let Some(method) = method {
        line["method"] = method.into();
    }
    log::event(line);
    done(json!({}))
}

async fn handle(app: &App, device: EndpointId, request: Request) -> Outcome {
    let devices = &app.devices;
    let data_dir = &app.config.data_dir;
    match request {
        Request::PairStart { token, name, passkey: false } => {
            let from_ticket = devices.paired.check_ticket(&token).ok_or(BAD_TICKET)?;
            let name = paired::device_name(from_ticket, &name);
            devices.paired.add(&token, device, &name, None).await?;
            done(json!({ "name": name, "paired": true }))
        }
        Request::PairStart { token, name, passkey: true } => {
            let from_ticket = devices.paired.check_ticket(&token).ok_or(BAD_TICKET)?;
            let name = paired::device_name(from_ticket, &name);
            let existing =
                devices.paired.all().iter().filter_map(|d| d.passkey.as_ref().map(|p| p.cred_id().clone())).collect();
            let challenge = devices.passkeys.start_registration(device, name, existing)?;
            done(json!({ "ceremony": challenge.ceremony, "options": challenge.options }))
        }
        Request::PairFinish { token, ceremony, credential } => {
            devices.paired.check_ticket(&token).ok_or(BAD_TICKET)?;
            let (name, passkey) = devices.passkeys.finish_registration(&ceremony, device, credential)?;
            devices.paired.add(&token, device, &name, Some(passkey)).await?;
            done(json!({ "name": name, "paired": true }))
        }
        Request::Pending { since, wait } => {
            paired_device(devices, device)?;
            let mut version = devices.version.subscribe();
            let wait = Duration::from_secs(wait).min(MAX_LONG_POLL);
            let _ = tokio::time::timeout(wait, version.wait_for(|current| *current != since)).await;
            // The device can be removed during the wait. It must not get the list after that.
            paired_device(devices, device)?;
            let version = *devices.version.borrow();
            let vault = app.vault.state().await.as_str();
            // The list has the request that expires first at the start: keep the newest.
            let mut items = that_fit(devices.open.list().into_iter().rev());
            items.reverse();
            let update = updates::info(data_dir);
            done(json!({
                "version": version,
                "items": items,
                "update": update["commit"],
                "update_time": update["time"],
                "vault": vault,
            }))
        }
        Request::Approve { id } => {
            let paired = paired_device(devices, device)?;
            if paired.passkey.is_some() {
                return Err("This device approves with its passkey.".into());
            }
            answer(devices, &paired, &id, "approved", Some("click"))
        }
        Request::Deny { id } => answer(devices, &paired_device(devices, device)?, &id, "denied", None),
        Request::ApproveStart { id } => {
            let paired = paired_device(devices, device)?;
            if !devices.open.is_waiting(&id) {
                return Err(ANSWERED.into());
            }
            let passkey = paired.passkey.as_ref().ok_or("This device was paired without a passkey. Use Approve.")?;
            let challenge = devices.passkeys.start_approval(device, passkey, id)?;
            done(json!({ "ceremony": challenge.ceremony, "options": challenge.options }))
        }
        Request::ApproveFinish { ceremony, credential } => {
            let paired = paired_device(devices, device)?;
            let (request, result) = match devices.passkeys.finish_approval(&ceremony, device, credential) {
                Ok(approved) => approved,
                Err(ApprovalError::Refused(reason)) => return Err(reason.into()),
                Err(ApprovalError::WrongSignature { request, detail }) => {
                    log::event(
                        json!({ "event": "passkey_failed", "device": paired.name, "item": request, "error": detail }),
                    );
                    return Err("The Windows Hello check failed.".into());
                }
            };
            devices
                .paired
                .update_passkey(device, |passkey| {
                    passkey.update_credential(&result);
                })
                .await;
            answer(devices, &paired, &request, "approved", Some("passkey"))
        }
        Request::History { limit } => {
            paired_device(devices, device)?;
            done(json!({ "entries": that_fit(app.history.newest((limit as usize).min(MAX_HISTORY))) }))
        }
        Request::UpdateInfo => {
            paired_device(devices, device)?;
            done(json!({ "update": updates::info(data_dir) }))
        }
        Request::UpdateDownload => {
            paired_device(devices, device)?;
            updates::build(data_dir).map(Body::Build).ok_or_else(|| "The broker has no desktop build.".to_owned())
        }
        Request::VaultUnlock { password } => {
            let paired = paired_device(devices, device)?;
            let unlocked = app.vault.unlock(password.expose()).await;
            drop(password);
            let result = match &unlocked {
                Ok(()) => "unlocked",
                Err(UnlockError::WrongPassword) => "wrong_password",
                Err(UnlockError::TooManyAttempts { .. }) => "too_many_attempts",
                Err(UnlockError::NotLoggedIn | UnlockError::Failed(_)) => "failed",
            };
            log::event(json!({ "event": "vault_unlock", "device": paired.name, "result": result }));
            unlocked.map_err(|error| error.message())?;
            done(json!({}))
        }
        Request::VaultLock => {
            let paired = paired_device(devices, device)?;
            app.vault.lock().await;
            log::event(json!({ "event": "vault_lock", "device": paired.name }));
            done(json!({}))
        }
        Request::Unpair => {
            paired_device(devices, device)?;
            devices.unpair(device).await?;
            // The approvals that this device gave must not stay valid without it.
            app.approvals.forget_grants();
            done(json!({}))
        }
        Request::RegisterPush { push } => {
            let paired = paired_device(devices, device)?;
            check_push(&push)?;
            devices.paired.set_push(device, push.clone()).await?;
            let kinds = [push.token.as_ref().map(|_| "alert"), push.start_token.as_ref().map(|_| "live_activity")];
            log::event(
                json!({ "event": "push_registered", "device": paired.name, "environment": push.environment, "kinds": kinds.iter().flatten().collect::<Vec<_>>() }),
            );
            done(json!({}))
        }
        Request::RegisterActivity { id, token } => {
            let paired = paired_device(devices, device)?;
            let push = paired.push.ok_or("Register the push address first.")?;
            if !is_token(&token) {
                return Err("The Live Activity token is not valid.".into());
            }
            devices.push.activity(&id, push, token);
            done(json!({}))
        }
    }
}

fn is_token(token: &str) -> bool {
    (64..=200).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn check_push(push: &agent_vault_protocol::PushRegistration) -> Result<(), String> {
    if !matches!(push.environment.as_str(), "sandbox" | "production") {
        return Err("The push environment is sandbox or production.".into());
    }
    if crate::push::public_key(&push.public_key).is_none() {
        return Err("The push key is not 32 bytes of base64.".into());
    }
    if [&push.token, &push.start_token].into_iter().flatten().any(|token| !is_token(token)) {
        return Err("A push token is not valid.".into());
    }
    Ok(())
}

/// The open connections of peers that are not paired, in the order of their arrival. A new
/// connection above the limit takes the place of the oldest one: a peer that is not paired must
/// not block the pairing of the person's devices.
struct UnpairedPlaces<T> {
    open: Arc<Mutex<Vec<Held<T>>>>,
    next: AtomicU64,
    limit: usize,
}

struct Held<T> {
    id: u64,
    value: T,
}

/// The place of one connection. It goes back when this value is dropped: when the connection
/// ends, or when it pairs.
struct UnpairedPlace<T> {
    open: Arc<Mutex<Vec<Held<T>>>>,
    id: u64,
}

impl<T> UnpairedPlaces<T> {
    fn new(limit: usize) -> Self {
        UnpairedPlaces { open: Arc::new(Mutex::new(Vec::new())), next: AtomicU64::new(0), limit }
    }

    /// Takes a place for a new connection, in place of the oldest when all are taken. Returns
    /// the value of the connection that lost its place, for the caller to close.
    fn admit(&self, value: T) -> (UnpairedPlace<T>, Option<T>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut open = self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let lost = (open.len() >= self.limit).then(|| open.remove(0).value);
        open.push(Held { id, value });
        drop(open);
        (UnpairedPlace { open: self.open.clone(), id }, lost)
    }
}

impl<T> Drop for UnpairedPlace<T> {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        open.retain(|held| held.id != self.id);
    }
}

#[derive(Clone)]
struct ApprovalProtocol {
    app: Arc<App>,
    paired: Arc<Semaphore>,
    unpaired: Arc<UnpairedPlaces<Connection>>,
}

impl ApprovalProtocol {
    fn new(app: Arc<App>) -> Self {
        ApprovalProtocol {
            app,
            paired: Arc::new(Semaphore::new(PAIRED_CONNECTIONS)),
            unpaired: Arc::new(UnpairedPlaces::new(UNPAIRED_CONNECTIONS)),
        }
    }
}

impl fmt::Debug for ApprovalProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApprovalProtocol")
    }
}

impl ProtocolHandler for ApprovalProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let device = connection.remote_id();
        // A peer that pairs gives its place back, so that a later connection cannot close it as
        // the oldest one and it does not use a place of the peers that are not paired.
        let mut place = None;
        let _slot = if self.app.devices.paired.find(device).is_some() {
            let Ok(slot) = self.paired.clone().try_acquire_owned() else {
                connection.close(VarInt::from_u32(0), TOO_MANY_CONNECTIONS);
                return Ok(());
            };
            Some(slot)
        } else {
            let (taken, lost) = self.unpaired.admit(connection.clone());
            if let Some(lost) = lost {
                lost.close(VarInt::from_u32(0), TOO_MANY_CONNECTIONS);
            }
            place = Some(taken);
            None
        };
        let leave = Arc::new(tokio::sync::Notify::new());
        loop {
            let (mut send, mut recv) = tokio::select! {
                _ = leave.notified(), if place.is_some() => {
                    place = None;
                    continue;
                }
                accepted = connection.accept_bi() => match accepted {
                    Ok(streams) => streams,
                    Err(_) => break,
                },
            };
            let app = self.app.clone();
            let leave = leave.clone();
            tokio::spawn(async move {
                let read = tokio::time::timeout(REQUEST_READ_TIMEOUT, recv.read_to_end(MAX_REQUEST)).await;
                let Ok(Ok(bytes)) = read else { return };
                let request = serde_json::from_slice::<Request>(&bytes);
                // The request can hold a master password.
                wipe(bytes);
                let outcome = match request {
                    Ok(request) => {
                        let pairs =
                            matches!(&request, Request::PairStart { passkey: false, .. } | Request::PairFinish { .. });
                        let outcome = handle(&app, device, request).await;
                        if pairs && outcome.is_ok() {
                            leave.notify_one();
                        }
                        outcome
                    }
                    Err(_) => Err("The request is not valid.".into()),
                };
                let bytes = match outcome {
                    Ok(Body::Build(bytes)) => bytes,
                    Ok(Body::Json(mut body)) => {
                        body["ok"] = true.into();
                        body.to_string().into_bytes()
                    }
                    Err(message) => json!({ "ok": false, "error": message }).to_string().into_bytes(),
                };
                let _ = send.write_all(&bytes).await;
                let _ = send.finish();
            });
        }
        Ok(())
    }
}

/// The protocol has no unidirectional streams, and a request is at most `MAX_REQUEST`. A peer
/// that is not paired must not make the broker hold the default buffers of many streams.
fn transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(8))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(128 * 1024))
        .receive_window(VarInt::from_u32(1024 * 1024))
        .build()
}

/// The broker's own key. The paired apps know the broker by it, so a new key means that each
/// app must pair again. The file is replaced in one step, so it never holds half a key.
fn secret_key(data_dir: &Path) -> io::Result<SecretKey> {
    let path = data_dir.join("iroh.key");
    if let Ok(bytes) = fs::read(&path)
        && let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Ok(SecretKey::from_bytes(&bytes));
    }
    let key = SecretKey::generate();
    files::replace_private(&path, &key.to_bytes())?;
    Ok(key)
}

/// Starts the server for the desktop apps. Without it the broker still works with the phone,
/// so a failure goes to the log and the broker continues.
pub async fn serve(app: Arc<App>) -> Option<Router> {
    let data_dir = &app.config.data_dir;
    let key = match secret_key(data_dir) {
        Ok(key) => key,
        Err(e) => {
            log::event(json!({ "event": "devices_failed", "error": format!("iroh key: {e}") }));
            return None;
        }
    };
    app.devices.push.set_key(key.clone());
    let endpoint =
        match Endpoint::builder(presets::N0).transport_config(transport_config()).secret_key(key).bind().await {
            Ok(endpoint) => endpoint,
            Err(e) => {
                log::event(json!({ "event": "devices_failed", "error": e.to_string() }));
                return None;
            }
        };
    let id = endpoint.id();
    let _ = app.devices.endpoint.set(id);
    let ports: Vec<u16> = endpoint.bound_sockets().iter().map(|socket| socket.port()).collect();
    let router = Router::builder(endpoint).accept(ALPN, ApprovalProtocol::new(app.clone())).spawn();
    log::event(json!({ "event": "devices_listening", "endpoint": id.to_string(), "ports": ports }));
    Some(router)
}
