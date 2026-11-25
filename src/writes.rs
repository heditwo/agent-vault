use std::{
    fs,
    io::{Read as _, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::PathBuf,
};

use serde::Serialize;

use super::*;

const MIN_LENGTH: u32 = 12;
const MAX_LENGTH: u32 = 128;
const DEFAULT_LENGTH: u32 = 24;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Change,
    Create,
}

#[derive(Serialize, Clone)]
pub struct PendingWrite {
    id: String,
    op: Op,
    status: &'static str,
    host: String,
    url: String,
    name: String,
    username: Option<String>,
    entry_id: Option<String>,
    old_password: Option<String>,
    new_password: String,
    notes: Option<String>,
    created: String,
    caller: Option<String>,
    #[serde(skip)]
    scope: String,
    #[serde(skip)]
    expires: Instant,
}

#[derive(Deserialize)]
pub struct WriteRequest {
    url: Option<String>,
    user: Option<String>,
    name: Option<String>,
    reason: Option<String>,
    length: Option<u32>,
    #[serde(default = "yes")]
    symbols: bool,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
pub struct WriteId {
    write_id: String,
}

pub fn random_id() -> String {
    let mut bytes = [0u8; 12];
    fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut bytes))
        .expect("/dev/urandom");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn file_for(app: &App, id: &str) -> PathBuf {
    PathBuf::from(&app.config.state_dir).join(format!("{id}.json"))
}

pub fn prepare_state_dir(dir: &str) -> std::io::Result<usize> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    Ok(fs::read_dir(dir)?.filter(|entry| entry.is_ok()).count())
}

fn save_file(app: &App, write: &PendingWrite) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(file_for(app, &write.id))?;
    file.write_all(serde_json::to_string_pretty(write)?.as_bytes())?;
    file.sync_all()
}

fn sanitize_reason(reason: Option<&str>) -> String {
    reason
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect()
}

fn has_lossy_notes(notes: Option<&str>) -> bool {
    notes.is_some_and(|notes| {
        notes.lines().any(|line| line.starts_with('#'))
            || notes.starts_with('\n')
            || notes.contains('\r')
    })
}

async fn sync(app: &App) {
    let synced = rbw(app, &["sync"]).await;
    if !synced.ok {
        log(json!({ "event": "sync_failed", "error": synced.stderr }));
    }
}

async fn generate(app: &App, length: u32, symbols: bool) -> Result<String, Reply> {
    let length = length.to_string();
    let mut args = vec!["generate", length.as_str()];
    if !symbols {
        args.push("--no-symbols");
    }
    let output = rbw(app, &args).await;
    let password = output.stdout.trim_end_matches('\n');
    if !output.ok || password.is_empty() || password.contains('\n') {
        return Err(error(StatusCode::BAD_GATEWAY, "rbw could not generate a password."));
    }
    Ok(password.to_owned())
}

struct Checked {
    url: String,
    host: String,
    origin: String,
    user: Option<String>,
    reason: String,
    length: u32,
}

fn check(request: &WriteRequest) -> Result<Checked, Reply> {
    let raw = request.url.as_deref().unwrap_or("").trim();
    let url = if raw.contains("://") { raw.to_owned() } else { format!("https://{raw}") };
    let reason = sanitize_reason(request.reason.as_deref());
    let parsed = url::Url::parse(&url).ok();
    let host = hostname(&url);
    let (Some(parsed), Some(host)) = (parsed, host) else {
        return Err(error(StatusCode::BAD_REQUEST, "Send 'url' (the site) and 'reason'."));
    };
    if reason.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "Send 'url' (the site) and 'reason'."));
    }
    let length = request.length.unwrap_or(DEFAULT_LENGTH);
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            &format!("'length' must be from {MIN_LENGTH} to {MAX_LENGTH}."),
        ));
    }
    Ok(Checked {
        origin: parsed.origin().ascii_serialization(),
        url,
        host,
        user: request.user.as_deref().map(str::trim).filter(|u| !u.is_empty()).map(str::to_owned),
        reason,
        length,
    })
}

fn open_write_for(app: &App, op: Op, host: &str, target: &str) -> Option<String> {
    let now = Instant::now();
    app.writes
        .lock()
        .unwrap()
        .values()
        .find(|w| {
            w.op == op
                && w.host == host
                && w.expires > now
                && (w.entry_id.as_deref() == Some(target) || w.username.as_deref() == Some(target))
        })
        .map(|w| w.id.clone())
}

fn busy(id: String) -> Reply {
    reply(
        StatusCode::CONFLICT,
        json!({ "error": "A change for this item waits for confirm or cancel.", "write_id": id }),
    )
}

async fn approve_write(app: &Arc<App>, caller: &Caller, key: Key, ask: Ask) -> Result<(), Reply> {
    match approval(app, caller, key, ask).await {
        None => Err(reply(
            StatusCode::ACCEPTED,
            json!({ "status": "pending", "retry": "Send the same request again to keep waiting." }),
        )),
        Some(status) if status == "approved" => Ok(()),
        Some(status) if status == "used" => Err(reply(
            StatusCode::FORBIDDEN,
            json!({ "status": status, "error": "This approval was already used. Send a new request." }),
        )),
        Some(status) => Err(reply(
            StatusCode::FORBIDDEN,
            json!({ "status": status, "error": "The user did not approve this request." }),
        )),
    }
}

fn store(app: &App, write: PendingWrite) -> Result<(), Reply> {
    save_file(app, &write).map_err(|e| {
        log(json!({ "event": "state_error", "error": e.to_string() }));
        error(StatusCode::INTERNAL_SERVER_ERROR, "Could not save the pending change.")
    })?;
    app.writes.lock().unwrap().insert(write.id.clone(), write);
    Ok(())
}

pub async fn change(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    change_as(app, Caller::http(), body).await
}

pub async fn change_as(app: Arc<App>, caller: Caller, body: Bytes) -> Reply {
    let Ok(request) = serde_json::from_slice::<WriteRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "Send a JSON body of at most 4 KiB.");
    };
    let checked = match check(&request) {
        Ok(checked) => checked,
        Err(response) => return response,
    };
    if !vault_unlocked(&app).await {
        return error(StatusCode::SERVICE_UNAVAILABLE, "The vault is locked. Ask the user to run 'agent-vault unlock'.");
    }
    sync(&app).await;
    let entry = match find_entry(&app, &checked.url, &checked.host, checked.user.as_deref()).await {
        Ok(entry) => entry,
        Err(response) => return response,
    };
    let entry_id = entry["id"].as_str().unwrap_or_default().to_owned();
    let name = entry["name"].as_str().unwrap_or("?").to_owned();
    let username = entry["data"]["username"].as_str().map(str::to_owned);
    let notes = entry["notes"].as_str().map(str::to_owned);
    if has_lossy_notes(notes.as_deref()) {
        return error(
            StatusCode::CONFLICT,
            "This item's notes would change if rbw saves it. Ask the user to change this password by hand.",
        );
    }
    if let Some(id) = open_write_for(&app, Op::Change, &checked.host, &entry_id) {
        return busy(id);
    }
    log(json!({ "event": "request", "type": "change", "host": checked.host, "entry": name, "reason": checked.reason }));

    let shown_user = username.as_deref().filter(|u| !u.is_empty()).unwrap_or("no username");
    let ask = Ask {
        title: "Agent wants to CHANGE a password".into(),
        style: "signal",
        seconds: 0,
        prompt: format!("{}: {name} ({shown_user}). Reason: {}", checked.host, checked.reason)
            .chars()
            .take(240)
            .collect(),
        single_use: true,
        log: json!({ "type": "change", "host": checked.host, "entry": name }),
    };
    if let Err(response) = approve_write(&app, &caller, (format!("change:{}", checked.host), entry_id.clone()), ask).await {
        return response;
    }

    let new_password = match generate(&app, checked.length, request.symbols).await {
        Ok(password) => password,
        Err(response) => return response,
    };
    let old_password = entry["data"]["password"].as_str().map(str::to_owned);
    let write = PendingWrite {
        id: random_id(),
        op: Op::Change,
        status: "pending",
        host: checked.host.clone(),
        url: checked.url,
        name: name.clone(),
        username: username.clone(),
        entry_id: Some(entry_id),
        old_password: old_password.clone(),
        new_password: new_password.clone(),
        notes,
        created: humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
        caller: caller.label.clone(),
        scope: caller.scope.clone(),
        expires: Instant::now() + app.config.write_timeout,
    };
    let id = write.id.clone();
    if let Err(response) = store(&app, write) {
        return response;
    }
    log(json!({ "event": "change_started", "write_id": id, "host": checked.host, "entry": name }));
    reply(
        StatusCode::OK,
        json!({
            "write_id": id,
            "name": name,
            "username": username,
            "old_password": old_password,
            "new_password": new_password,
            "expires_in": app.config.write_timeout.as_secs(),
            "next": "Fill the site's change-password form, then confirm (only if the site accepted it) or cancel with write_id.",
        }),
    )
}

pub async fn create(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    create_as(app, Caller::http(), body).await
}

pub async fn create_as(app: Arc<App>, caller: Caller, body: Bytes) -> Reply {
    let Ok(request) = serde_json::from_slice::<WriteRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "Send a JSON body of at most 4 KiB.");
    };
    let checked = match check(&request) {
        Ok(checked) => checked,
        Err(response) => return response,
    };
    let Some(user) = checked.user.clone() else {
        return error(StatusCode::BAD_REQUEST, "Send 'user': the username or email for the new account.");
    };
    let name = request
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(&checked.host)
        .chars()
        .take(200)
        .collect::<String>();
    if !vault_unlocked(&app).await {
        return error(StatusCode::SERVICE_UNAVAILABLE, "The vault is locked. Ask the user to run 'agent-vault unlock'.");
    }
    sync(&app).await;
    if find_entry(&app, &checked.url, &checked.host, Some(&user)).await.is_ok() {
        return error(
            StatusCode::CONFLICT,
            "A login for this site and user already exists. Use /change to change its password.",
        );
    }
    if let Some(id) = open_write_for(&app, Op::Create, &checked.host, &user) {
        return busy(id);
    }
    log(json!({ "event": "request", "type": "create", "host": checked.host, "entry": name, "reason": checked.reason }));

    let ask = Ask {
        title: "Agent wants to SAVE a new login".into(),
        style: "signal",
        seconds: 0,
        prompt: format!("{}: new login {name} ({user}). Reason: {}", checked.host, checked.reason)
            .chars()
            .take(240)
            .collect(),
        single_use: true,
        log: json!({ "type": "create", "host": checked.host, "entry": name }),
    };
    if let Err(response) = approve_write(&app, &caller, (format!("create:{}", checked.host), user.clone()), ask).await {
        return response;
    }

    let password = match generate(&app, checked.length, request.symbols).await {
        Ok(password) => password,
        Err(response) => return response,
    };
    let write = PendingWrite {
        id: random_id(),
        op: Op::Create,
        status: "pending",
        host: checked.host.clone(),
        url: checked.origin,
        name: name.clone(),
        username: Some(user.clone()),
        entry_id: None,
        old_password: None,
        new_password: password.clone(),
        notes: None,
        created: humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
        caller: caller.label.clone(),
        scope: caller.scope.clone(),
        expires: Instant::now() + app.config.write_timeout,
    };
    let id = write.id.clone();
    if let Err(response) = store(&app, write) {
        return response;
    }
    log(json!({ "event": "create_started", "write_id": id, "host": checked.host, "entry": name }));
    reply(
        StatusCode::OK,
        json!({
            "write_id": id,
            "name": name,
            "username": user,
            "password": password,
            "expires_in": app.config.write_timeout.as_secs(),
            "next": "Fill the site's sign-up form, then confirm (only if the site accepted it) or cancel with write_id.",
        }),
    )
}

fn take_open(app: &App, caller: &Caller, id: &str) -> Result<PendingWrite, Reply> {
    let mut writes = app.writes.lock().unwrap();
    match writes.get(id) {
        Some(write) if write.expires > Instant::now() && write.scope == caller.scope => Ok(writes.remove(id).unwrap()),
        _ => Err(error(
            StatusCode::NOT_FOUND,
            "No open change has this write_id for this session. It was finished, it expired, or another session started it.",
        )),
    }
}

async fn save_to_vault(app: &App, write: &PendingWrite) -> Result<(), String> {
    match write.op {
        Op::Change => {
            let id = write.entry_id.as_deref().unwrap_or_default();
            sync(app).await;
            let current = rbw(app, &["get", "--raw", id]).await;
            let current: Value = serde_json::from_str(&current.stdout).map_err(|_| "rbw could not read the item.")?;
            if current["data"]["password"].as_str() != write.old_password.as_deref()
                || current["notes"].as_str() != write.notes.as_deref()
            {
                return Err("The item changed in the vault after the request.".into());
            }
            let mut input = format!("{}\n", write.new_password);
            if let Some(notes) = &write.notes {
                input.push_str(&format!("\n{notes}\n"));
            }
            let edited = rbw_with_input(app, &["edit", id], Some(&input)).await;
            if !edited.ok {
                return Err(format!("rbw edit failed: {}", edited.stderr));
            }
            let check = rbw(app, &["get", "--raw", id]).await;
            let saved: Value = serde_json::from_str(&check.stdout).unwrap_or_default();
            if saved["data"]["password"].as_str() != Some(write.new_password.as_str()) {
                return Err("rbw edit did not save the new password.".into());
            }
        }
        Op::Create => {
            let user = write.username.as_deref().unwrap_or_default();
            let input = format!("{}\n", write.new_password);
            let added = rbw_with_input(
                app,
                &["add", &write.name, user, "--uri", &write.url],
                Some(&input),
            )
            .await;
            if !added.ok {
                return Err(format!("rbw add failed: {}", added.stderr));
            }
        }
    }
    Ok(())
}

pub async fn confirm(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    confirm_as(app, Caller::http(), body).await
}

pub async fn confirm_as(app: Arc<App>, caller: Caller, body: Bytes) -> Reply {
    let Ok(WriteId { write_id }) = serde_json::from_slice(&body) else {
        return error(StatusCode::BAD_REQUEST, "Send 'write_id'.");
    };
    let _serial = app.write_lock.lock().await;
    let write = match take_open(&app, &caller, &write_id) {
        Ok(write) => write,
        Err(response) => return response,
    };
    match save_to_vault(&app, &write).await {
        Ok(()) => {
            let _ = fs::remove_file(file_for(&app, &write.id));
            log(json!({ "event": "saved", "write_id": write.id, "op": write.op, "host": write.host, "entry": write.name }));
            reply(StatusCode::OK, json!({ "ok": true, "saved": true }))
        }
        Err(message) => {
            let mut failed = write.clone();
            failed.status = "save_failed";
            let _ = save_file(&app, &failed);
            log(json!({ "event": "save_failed", "write_id": write.id, "host": write.host, "error": message }));
            notify_unsaved(&app, &write, "could not be saved to Bitwarden").await;
            reply(
                StatusCode::BAD_GATEWAY,
                json!({ "error": message, "saved": false, "note": "The user was told. Do not try again." }),
            )
        }
    }
}

pub async fn cancel(State(app): State<Arc<App>>, body: Bytes) -> Reply {
    cancel_as(app, Caller::http(), body).await
}

pub async fn cancel_as(app: Arc<App>, caller: Caller, body: Bytes) -> Reply {
    let Ok(WriteId { write_id }) = serde_json::from_slice(&body) else {
        return error(StatusCode::BAD_REQUEST, "Send 'write_id'.");
    };
    let mut write = match take_open(&app, &caller, &write_id) {
        Ok(write) => write,
        Err(response) => return response,
    };
    write.status = "cancelled";
    let _ = save_file(&app, &write);
    log(json!({ "event": "cancelled", "write_id": write.id, "host": write.host, "entry": write.name }));
    reply(StatusCode::OK, json!({ "ok": true, "saved": false }))
}

async fn notify_unsaved(app: &App, write: &PendingWrite, what: &str) {
    let op = match write.op {
        Op::Change => "password change",
        Op::Create => "new login",
    };
    let body = format!(
        "The {op} for {} ({}) {what}. The password is kept on the vault machine. Run 'agent-vault pending' to see it.",
        write.host, write.name
    );
    if let Err(message) = hark(app, Method::POST, "/notifications", Some(json!({ "title": "agent-vault", "body": body }))).await {
        log(json!({ "event": "hark_error", "error": message }));
    }
}

pub async fn report_interrupted(app: Arc<App>) {
    let Ok(entries) = fs::read_dir(&app.config.state_dir) else {
        return;
    };
    let mut sites = Vec::new();
    for path in entries.flatten().map(|entry| entry.path()) {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let Ok(mut write) = serde_json::from_str::<Value>(&text) else { continue };
        if write["status"] != "pending" {
            continue;
        }
        write["status"] = "interrupted".into();
        let saved = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| file.write_all(serde_json::to_string_pretty(&write).unwrap_or_default().as_bytes()));
        if saved.is_ok() {
            sites.push(write["host"].as_str().unwrap_or("?").to_owned());
        }
    }
    if sites.is_empty() {
        return;
    }
    log(json!({ "event": "interrupted", "count": sites.len() }));
    let body = format!(
        "agent-vault restarted during {} unsaved change(s) ({}). Nothing was saved to Bitwarden. Run 'agent-vault pending' to see them.",
        sites.len(),
        sites.join(", ")
    );
    if let Err(message) = hark(&app, Method::POST, "/notifications", Some(json!({ "title": "agent-vault", "body": body }))).await {
        log(json!({ "event": "hark_error", "error": message }));
    }
}

pub async fn expire_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        tick.tick().await;
        let now = Instant::now();
        let expired: Vec<PendingWrite> = {
            let mut writes = app.writes.lock().unwrap();
            let ids: Vec<String> = writes.values().filter(|w| w.expires <= now).map(|w| w.id.clone()).collect();
            ids.iter().filter_map(|id| writes.remove(id)).collect()
        };
        for mut write in expired {
            write.status = "unconfirmed";
            let _ = save_file(&app, &write);
            log(json!({ "event": "unconfirmed", "write_id": write.id, "host": write.host, "entry": write.name }));
            notify_unsaved(&app, &write, "was not confirmed by the agent").await;
        }
    }
}
