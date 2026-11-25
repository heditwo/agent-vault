use std::{
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::PathBuf,
};

use agent_vault_protocol::{ALPN, Item, MAX_MESSAGE, ORIGIN, RP_ID, Request};

enum Answer {
    Json(Value),
    Bytes(Vec<u8>),
}
use iroh::{
    Endpoint, EndpointId, SecretKey,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router as IrohRouter},
};
use serde::Serialize;
use tokio::sync::oneshot;
use webauthn_rs::prelude::*;

use super::*;

const ENROLL_SECONDS: u64 = 600;
const CEREMONY_SECONDS: u64 = 300;
const USER_ID: u128 = 0x6167_656e_742d_7661_756c_742d_6f77_6e65;

struct Open {
    title: String,
    prompt: String,
    expires: Instant,
    decide: Option<oneshot::Sender<(String, String)>>,
}

struct Ceremony<T> {
    state: T,
    device: EndpointId,
    item: String,
    started: Instant,
}

#[derive(Serialize, Deserialize)]
struct Device {
    name: String,
    endpoint: EndpointId,
    created: String,
    #[serde(default)]
    passkey: Option<Passkey>,
}

pub struct Devices {
    pub data_dir: PathBuf,
    webauthn: Webauthn,
    open: Mutex<HashMap<String, Open>>,
    auths: Mutex<HashMap<String, Ceremony<PasskeyAuthentication>>>,
    regs: Mutex<HashMap<String, Ceremony<PasskeyRegistration>>>,
    file_lock: tokio::sync::Mutex<()>,
    version: tokio::sync::watch::Sender<u64>,
}

impl Devices {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        let origin = Url::parse(ORIGIN).map_err(|e| e.to_string())?;
        let webauthn = WebauthnBuilder::new(RP_ID, &origin)
            .and_then(|builder| builder.rp_name("agent-vault").build())
            .map_err(|e| e.to_string())?;
        Ok(Self {
            data_dir,
            webauthn,
            open: Mutex::default(),
            auths: Mutex::default(),
            regs: Mutex::default(),
            file_lock: tokio::sync::Mutex::new(()),
            version: tokio::sync::watch::Sender::new(1),
        })
    }

    pub fn open(&self, id: &str, title: &str, prompt: &str, expires_in: Duration) -> oneshot::Receiver<(String, String)> {
        let (decide, decision) = oneshot::channel();
        {
            let mut open = self.open.lock().unwrap();
            let now = Instant::now();
            open.retain(|_, item| item.expires > now);
            open.insert(id.to_owned(), Open { title: title.to_owned(), prompt: prompt.to_owned(), expires: now + expires_in, decide: Some(decide) });
        }
        self.changed();
        decision
    }

    pub fn close(&self, id: &str) {
        if self.open.lock().unwrap().remove(id).is_some() {
            self.changed();
        }
    }

    pub fn changed(&self) {
        self.version.send_modify(|version| *version += 1);
    }

    fn decide(&self, id: &str, status: &str, by: &str) -> bool {
        let sender = self.open.lock().unwrap().get_mut(id).and_then(|item| item.decide.take());
        let sent = sender.is_some_and(|sender| sender.send((status.to_owned(), by.to_owned())).is_ok());
        if sent {
            self.changed();
        }
        sent
    }

    fn is_open(&self, id: &str) -> bool {
        self.open.lock().unwrap().get(id).is_some_and(|item| item.decide.is_some() && item.expires > Instant::now())
    }

    fn items(&self) -> Vec<Item> {
        let now = Instant::now();
        let mut items: Vec<(Instant, Item)> = self
            .open
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, item)| item.expires > now && item.decide.is_some())
            .map(|(id, item)| {
                (item.expires, Item {
                    id: id.clone(),
                    title: item.title.clone(),
                    prompt: item.prompt.clone(),
                    expires_in: item.expires.saturating_duration_since(now).as_secs(),
                })
            })
            .collect();
        items.sort_by_key(|(expires, _)| *expires);
        items.into_iter().map(|(_, item)| item).collect()
    }

    fn devices_path(&self) -> PathBuf {
        self.data_dir.join("devices.json")
    }

    fn load(&self) -> Vec<Device> {
        fs::read_to_string(self.devices_path())
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn save(&self, devices: &[Device]) -> std::io::Result<()> {
        let path = self.devices_path();
        let temporary = path.with_extension("json.tmp");
        let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
        file.write_all(serde_json::to_string_pretty(devices)?.as_bytes())?;
        file.sync_all()?;
        fs::rename(temporary, path)
    }

    fn enrollment(&self, token: &str) -> Option<String> {
        let path = self.data_dir.join("device-enroll");
        let age = fs::metadata(&path).ok()?.modified().ok()?.elapsed().ok()?;
        if age > Duration::from_secs(ENROLL_SECONDS) {
            let _ = fs::remove_file(&path);
            return None;
        }
        let text = fs::read_to_string(&path).ok()?;
        let mut lines = text.lines();
        let expected = lines.next()?.trim();
        let equal = expected.len() == token.len()
            && expected.bytes().zip(token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
        if !equal || expected.len() < 20 {
            return None;
        }
        Some(lines.next().map(str::trim).filter(|n| !n.is_empty()).unwrap_or("device").chars().take(60).collect())
    }
}

async fn add_device(devices: &Devices, endpoint: EndpointId, name: String, passkey: Option<Passkey>) -> Result<(), String> {
    let method = if passkey.is_some() { "passkey" } else { "click" };
    let _guard = devices.file_lock.lock().await;
    let mut all = devices.load();
    all.retain(|d| d.endpoint != endpoint);
    all.push(Device {
        name: name.clone(),
        endpoint,
        created: humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
        passkey,
    });
    devices.save(&all).map_err(|e| format!("Could not save the device: {e}"))?;
    let _ = fs::remove_file(devices.data_dir.join("device-enroll"));
    log(json!({ "event": "device_added", "name": name, "endpoint": endpoint.fmt_short().to_string(), "method": method }));
    Ok(())
}

fn sweep<T>(map: &mut HashMap<String, Ceremony<T>>) {
    map.retain(|_, ceremony| ceremony.started.elapsed() < Duration::from_secs(CEREMONY_SECONDS));
}

fn ok(mut body: Value) -> Value {
    body["ok"] = true.into();
    body
}

fn fail(message: impl Into<String>) -> Value {
    json!({ "ok": false, "error": message.into() })
}

async fn handle(app: &App, device: EndpointId, request: Request) -> Answer {
    if let Request::UpdateDownload = request {
        if !app.devices.load().iter().any(|d| d.endpoint == device) {
            return Answer::Json(fail("This device is not paired."));
        }
        return match fs::read(app.devices.data_dir.join("desktop/agent-vault.exe")) {
            Ok(bytes) => Answer::Bytes(bytes),
            Err(_) => Answer::Json(fail("The broker has no desktop build.")),
        };
    }
    Answer::Json(handle_json(app, device, request).await)
}

async fn handle_json(app: &App, device: EndpointId, request: Request) -> Value {
    let devices = &app.devices;
    match request {
        Request::PairStart { token, name, passkey } => {
            let Some(enroll_name) = devices.enrollment(&token) else {
                return fail("This ticket is not valid or expired. Run 'agent-vault device add' again.");
            };
            let name: String = if !enroll_name.is_empty() && enroll_name != "device" {
                enroll_name
            } else if name.trim().is_empty() {
                "device".into()
            } else {
                name.trim().chars().take(60).collect()
            };
            if !passkey {
                return match add_device(devices, device, name.clone(), None).await {
                    Ok(()) => ok(json!({ "name": name, "paired": true })),
                    Err(e) => fail(e),
                };
            }
            let existing: Vec<CredentialID> =
                devices.load().iter().filter_map(|d| d.passkey.as_ref().map(|p| p.cred_id().clone())).collect();
            let started = devices.webauthn.start_passkey_registration(Uuid::from_u128(USER_ID), "agent-vault", "agent-vault approvals", Some(existing));
            let (options, state) = match started {
                Ok(started) => started,
                Err(e) => return fail(e.to_string()),
            };
            let ceremony = writes::random_id();
            let mut regs = devices.regs.lock().unwrap();
            sweep(&mut regs);
            regs.insert(ceremony.clone(), Ceremony { state, device, item: name, started: Instant::now() });
            ok(json!({ "ceremony": ceremony, "options": options }))
        }
        Request::PairFinish { token, ceremony, credential } => {
            if devices.enrollment(&token).is_none() {
                return fail("This ticket is not valid or expired. Run 'agent-vault device add' again.");
            }
            let Some(ceremony) = devices.regs.lock().unwrap().remove(&ceremony) else {
                return fail("Pairing took too long. Start again.");
            };
            if ceremony.device != device {
                return fail("Pairing must finish on the device that started it.");
            }
            let Ok(credential) = serde_json::from_value::<RegisterPublicKeyCredential>(credential) else {
                return fail("The passkey answer is not valid.");
            };
            let passkey = match devices.webauthn.finish_passkey_registration(&credential, &ceremony.state) {
                Ok(passkey) => passkey,
                Err(e) => return fail(format!("The passkey was not accepted: {e}")),
            };
            match add_device(devices, device, ceremony.item.clone(), Some(passkey)).await {
                Ok(()) => ok(json!({ "name": ceremony.item, "paired": true })),
                Err(e) => fail(e),
            }
        }
        other => {
            let Some(paired) = devices.load().into_iter().find(|d| d.endpoint == device) else {
                return fail("This device is not paired. Run 'agent-vault device add' and pair again.");
            };
            authorized(app, paired, other).await
        }
    }
}

async fn authorized(app: &App, paired: Device, request: Request) -> Value {
    let devices = &app.devices;
    match request {
        Request::Pending { since, wait } => {
            let mut version = devices.version.subscribe();
            let wait = Duration::from_secs(wait.min(55));
            let _ = tokio::time::timeout(wait, version.wait_for(|current| *current != since)).await;
            let version = *devices.version.borrow();
            let update = fs::read_to_string(devices.data_dir.join("desktop/version.json"))
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .and_then(|info| info["commit"].as_str().map(str::to_owned));
            ok(json!({ "version": version, "items": devices.items(), "update": update }))
        }
        Request::Approve { id } => {
            if paired.passkey.is_some() {
                return fail("This device approves with its passkey.");
            }
            if devices.decide(&id, "approved", &paired.name) {
                log(json!({ "event": "device_decision", "device": paired.name, "item": id, "status": "approved", "method": "click" }));
                ok(json!({}))
            } else {
                fail("This request was already answered or expired.")
            }
        }
        Request::Deny { id } => {
            if devices.decide(&id, "denied", &paired.name) {
                log(json!({ "event": "device_decision", "device": paired.name, "item": id, "status": "denied" }));
                ok(json!({}))
            } else {
                fail("This request was already answered or expired.")
            }
        }
        Request::ApproveStart { id } => {
            if !devices.is_open(&id) {
                return fail("This request was already answered or expired.");
            }
            let Some(passkey) = paired.passkey.as_ref() else {
                return fail("This device was paired without a passkey. Use Approve.");
            };
            let (options, state) = match devices.webauthn.start_passkey_authentication(std::slice::from_ref(passkey)) {
                Ok(started) => started,
                Err(e) => return fail(e.to_string()),
            };
            let ceremony = writes::random_id();
            let mut auths = devices.auths.lock().unwrap();
            sweep(&mut auths);
            auths.insert(ceremony.clone(), Ceremony { state, device: paired.endpoint, item: id, started: Instant::now() });
            ok(json!({ "ceremony": ceremony, "options": options }))
        }
        Request::ApproveFinish { ceremony, credential } => {
            let Some(ceremony) = devices.auths.lock().unwrap().remove(&ceremony) else {
                return fail("This approval took too long. Try again.");
            };
            if ceremony.device != paired.endpoint {
                return fail("The approval must finish on the device that started it.");
            }
            let Ok(credential) = serde_json::from_value::<PublicKeyCredential>(credential) else {
                return fail("The passkey answer is not valid.");
            };
            let result = match devices.webauthn.finish_passkey_authentication(&credential, &ceremony.state) {
                Ok(result) => result,
                Err(e) => {
                    log(json!({ "event": "passkey_failed", "device": paired.name, "item": ceremony.item, "error": e.to_string() }));
                    return fail("The Windows Hello check failed.");
                }
            };
            {
                let _guard = devices.file_lock.lock().await;
                let mut all = devices.load();
                for device in all.iter_mut().filter(|d| d.endpoint == paired.endpoint) {
                    if let Some(passkey) = device.passkey.as_mut() {
                        passkey.update_credential(&result);
                    }
                }
                let _ = devices.save(&all);
            }
            if devices.decide(&ceremony.item, "approved", &paired.name) {
                log(json!({ "event": "device_decision", "device": paired.name, "item": ceremony.item, "status": "approved" }));
                ok(json!({}))
            } else {
                fail("This request was already answered or expired.")
            }
        }
        Request::History { limit } => ok(json!({ "entries": crate::history::read(&devices.data_dir, limit.min(500) as usize) })),
        Request::UpdateInfo => {
            let update = fs::read_to_string(devices.data_dir.join("desktop/version.json"))
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .unwrap_or(Value::Null);
            ok(json!({ "update": update }))
        }
        Request::PairStart { .. } | Request::PairFinish { .. } | Request::UpdateDownload => fail("This device is already paired."),
    }
}

#[derive(Clone)]
struct Approvals(Arc<App>);

impl std::fmt::Debug for Approvals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Approvals")
    }
}

impl ProtocolHandler for Approvals {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let device = connection.remote_id();
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let app = self.0.clone();
            tokio::spawn(async move {
                let answer = match recv.read_to_end(MAX_MESSAGE).await {
                    Ok(bytes) => match serde_json::from_slice::<Request>(&bytes) {
                        Ok(request) => handle(&app, device, request).await,
                        Err(_) => Answer::Json(fail("The request is not valid.")),
                    },
                    Err(_) => return,
                };
                let bytes = match answer {
                    Answer::Json(value) => value.to_string().into_bytes(),
                    Answer::Bytes(bytes) => bytes,
                };
                let _ = send.write_all(&bytes).await;
                let _ = send.finish();
            });
        }
        Ok(())
    }
}

fn secret_key(data_dir: &std::path::Path) -> std::io::Result<SecretKey> {
    let path = data_dir.join("iroh.key");
    if let Ok(bytes) = fs::read(&path)
        && let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Ok(SecretKey::from_bytes(&bytes));
    }
    let key = SecretKey::generate();
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&path)?;
    file.write_all(&key.to_bytes())?;
    file.sync_all()?;
    Ok(key)
}

/// A deploy writes the served build after its approval; announce it to the apps' long polls
/// at once instead of at their next timeout.
async fn watch_desktop_build(app: Arc<App>) {
    let path = app.devices.data_dir.join("desktop/version.json");
    let stamp = |path: &std::path::Path| fs::metadata(path).and_then(|m| m.modified()).ok();
    let mut last = stamp(&path);
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tick.tick().await;
        let now = stamp(&path);
        if now != last {
            last = now;
            app.devices.changed();
        }
    }
}

pub async fn serve(app: Arc<App>) -> Option<IrohRouter> {
    let data_dir = app.devices.data_dir.clone();
    let key = match secret_key(&data_dir) {
        Ok(key) => key,
        Err(e) => {
            log(json!({ "event": "devices_failed", "error": format!("iroh key: {e}") }));
            return None;
        }
    };
    let endpoint = match Endpoint::builder(presets::N0).secret_key(key).bind().await {
        Ok(endpoint) => endpoint,
        Err(e) => {
            log(json!({ "event": "devices_failed", "error": e.to_string() }));
            return None;
        }
    };
    let id = endpoint.id().to_string();
    let _ = fs::write(data_dir.join("endpoint-id"), format!("{id}\n"));
    let router = IrohRouter::builder(endpoint).accept(ALPN, Approvals(app.clone())).spawn();
    tokio::spawn(watch_desktop_build(app.clone()));
    log(json!({ "event": "devices_listening", "endpoint": id }));
    Some(router)
}
