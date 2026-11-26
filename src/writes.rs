//! Writing to the vault: a password change or a new login. The broker makes the password and
//! gives it to the agent, and saves it to Bitwarden only after the agent confirms that the site
//! accepted it. Each change is on disk before the agent has the password, so it cannot be lost.

use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    app::App,
    approvals::{self, Ask, Caller, Subject},
    files, log, prompt,
    reply::Reply,
    secrets::given,
    site::Site,
};

const MIN_LENGTH: u32 = 12;
const MAX_LENGTH: u32 = 128;
const DEFAULT_LENGTH: u32 = 24;
const MAX_NAME: usize = 200;
const EXPIRY_CHECK: Duration = Duration::from_secs(30);

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Change,
    Create,
}

/// The state that `agent-vault pending` shows. A restart also writes `interrupted`.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Cancelled,
    SaveFailed,
    Unconfirmed,
}

#[derive(Serialize, Clone)]
struct PendingWrite {
    id: String,
    op: Op,
    status: Status,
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
    pub url: Option<String>,
    pub user: Option<String>,
    pub name: Option<String>,
    pub reason: Option<String>,
    pub length: Option<u32>,
    pub symbols: Option<bool>,
}

#[derive(Deserialize)]
pub struct WriteId {
    pub write_id: String,
}

pub struct Writes {
    dir: PathBuf,
    open: Mutex<HashMap<String, PendingWrite>>,
    /// One save to Bitwarden at a time: `rbw edit` reads and then writes the whole item.
    saving: tokio::sync::Mutex<()>,
}

impl Writes {
    pub fn new(dir: PathBuf) -> Self {
        Writes { dir, open: Mutex::default(), saving: tokio::sync::Mutex::new(()) }
    }

    /// Makes the directory and returns how many changes an earlier run left in it.
    pub fn prepare(&self) -> std::io::Result<usize> {
        files::create_private_dir(&self.dir)?;
        Ok(fs::read_dir(&self.dir)?.filter(|entry| entry.is_ok()).count())
    }

    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn save_file(&self, write: &PendingWrite) -> std::io::Result<()> {
        files::write_private(&self.file(&write.id), serde_json::to_string_pretty(write)?.as_bytes())
    }

    fn keep_as(&self, write: &mut PendingWrite, status: Status) {
        write.status = status;
        if let Err(e) = self.save_file(write) {
            log::event(json!({ "event": "state_error", "write_id": write.id, "error": e.to_string() }));
        }
    }

    fn start(&self, write: PendingWrite) -> Result<(), Reply> {
        self.save_file(&write).map_err(|e| {
            log::event(json!({ "event": "state_error", "error": e.to_string() }));
            Reply::error(StatusCode::INTERNAL_SERVER_ERROR, "Could not save the pending change.")
        })?;
        self.open.lock().unwrap().insert(write.id.clone(), write);
        Ok(())
    }

    /// The ID of an open write of this kind for the same item (`change`) or user (`create`).
    fn open_for(&self, op: Op, host: &str, target: &str) -> Option<String> {
        let now = Instant::now();
        let open = self.open.lock().unwrap();
        open.values()
            .find(|w| {
                w.op == op
                    && w.host == host
                    && w.expires > now
                    && (w.entry_id.as_deref() == Some(target) || w.username.as_deref() == Some(target))
            })
            .map(|w| w.id.clone())
    }

    /// Only the caller that started a write can finish it.
    fn take(&self, caller: &Caller, id: &str) -> Result<PendingWrite, Reply> {
        let mut open = self.open.lock().unwrap();
        match open.get(id) {
            Some(write) if write.expires > Instant::now() && write.scope == caller.scope => {
                Ok(open.remove(id).unwrap())
            }
            _ => Err(Reply::error(
                StatusCode::NOT_FOUND,
                "No open change has this write_id for this session. It was finished, it expired, or another session started it.",
            )),
        }
    }

    fn take_expired(&self) -> Vec<PendingWrite> {
        let now = Instant::now();
        let mut open = self.open.lock().unwrap();
        let ids: Vec<String> = open.values().filter(|w| w.expires <= now).map(|w| w.id.clone()).collect();
        ids.iter().filter_map(|id| open.remove(id)).collect()
    }
}

fn busy(id: String) -> Reply {
    Reply::new(
        StatusCode::CONFLICT,
        json!({ "error": "A change for this item waits for confirm or cancel.", "write_id": id }),
    )
}

/// `rbw edit` drops note lines that start with `#` and changes some line breaks.
fn has_lossy_notes(notes: Option<&str>) -> bool {
    notes.is_some_and(|notes| {
        notes.lines().any(|line| line.starts_with('#')) || notes.starts_with('\n') || notes.contains('\r')
    })
}

struct Checked {
    site: Site,
    reason: String,
    length: u32,
    symbols: bool,
}

fn check(request: &WriteRequest) -> Result<Checked, Reply> {
    const USAGE: &str = "Send 'url' (the site) and 'reason'.";
    let reason = prompt::clean(request.reason.as_deref().unwrap_or(""), prompt::MAX_REASON);
    let site = Site::parse(request.url.as_deref().unwrap_or("")).filter(|_| !reason.is_empty());
    let Some(site) = site else {
        return Err(Reply::bad_request(USAGE));
    };
    let length = request.length.unwrap_or(DEFAULT_LENGTH);
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return Err(Reply::bad_request(&format!("'length' must be from {MIN_LENGTH} to {MAX_LENGTH}.")));
    }
    Ok(Checked { site, reason, length, symbols: request.symbols.unwrap_or(true) })
}

async fn new_password(app: &App, checked: &Checked) -> Result<String, Reply> {
    app.vault
        .generate_password(checked.length, checked.symbols)
        .await
        .ok_or_else(|| Reply::error(StatusCode::BAD_GATEWAY, "rbw could not generate a password."))
}

pub async fn change(app: &Arc<App>, caller: &Caller, request: WriteRequest) -> Result<Reply, Reply> {
    let checked = check(&request)?;
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    app.vault.sync().await;
    let entry = app.vault.find_login(&checked.site, given(&request.user)).await?;
    let host = checked.site.host.as_str();
    let name = entry.name().to_owned();
    if has_lossy_notes(entry.notes()) {
        return Err(Reply::error(
            StatusCode::CONFLICT,
            "This item's notes would change if rbw saves it. Ask the user to change this password by hand.",
        ));
    }
    if let Some(id) = app.writes.open_for(Op::Change, host, entry.id()) {
        return Err(busy(id));
    }
    log::event(json!({ "event": "request", "type": "change", "host": host, "entry": name, "reason": checked.reason }));

    let shown_user = prompt::name(entry.field("username").unwrap_or("no username"));
    let ask = Ask {
        title: "Agent wants to CHANGE a password".into(),
        prompt: prompt::compose(
            caller.label.as_deref(),
            host,
            &format!("{} ({shown_user})", prompt::name(&name)),
            &checked.reason,
        ),
        style: "signal",
        wait: None,
        single_use: true,
        log: caller.tag(json!({ "type": "change", "host": host, "entry": name })),
    };
    approvals::request(app, Subject::new(caller, format!("change:{host}"), entry.id()), ask).await.refusal()?;

    let new_password = new_password(app, &checked).await?;
    let write = PendingWrite {
        id: files::random_id(),
        op: Op::Change,
        status: Status::Pending,
        host: host.to_owned(),
        url: checked.site.url.clone(),
        name: name.clone(),
        username: entry.username().map(str::to_owned),
        entry_id: Some(entry.id().to_owned()),
        old_password: entry.password().map(str::to_owned),
        new_password: new_password.clone(),
        notes: entry.notes().map(str::to_owned),
        created: log::timestamp(),
        caller: caller.label.clone(),
        scope: caller.scope.clone(),
        expires: Instant::now() + app.config.write_timeout,
    };
    let id = write.id.clone();
    app.writes.start(write)?;
    log::event(json!({ "event": "change_started", "write_id": id, "host": host, "entry": name }));
    Ok(Reply::ok(json!({
        "write_id": id,
        "name": name,
        "username": entry.username(),
        "old_password": entry.password(),
        "new_password": new_password,
        "expires_in": app.config.write_timeout.as_secs(),
        "next": "Fill the site's change-password form, then confirm (only if the site accepted it) or cancel with write_id.",
    })))
}

/// A name or user name from the agent goes to the vault and to `agent-vault pending` as it is,
/// so it must not hold characters that a terminal or a prompt does not show.
fn plain<'a>(value: &'a str, field: &str) -> Result<&'a str, Reply> {
    if !prompt::is_plain(value) {
        return Err(Reply::bad_request(&format!("'{field}' must be one line without control characters.")));
    }
    Ok(value)
}

pub async fn create(app: &Arc<App>, caller: &Caller, request: WriteRequest) -> Result<Reply, Reply> {
    let checked = check(&request)?;
    let host = checked.site.host.as_str();
    let Some(user) = given(&request.user) else {
        return Err(Reply::bad_request("Send 'user': the username or email for the new account."));
    };
    let user = plain(user, "user")?.to_owned();
    let name: String = plain(given(&request.name).unwrap_or(host), "name")?.chars().take(MAX_NAME).collect();
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    app.vault.sync().await;
    if app.vault.find_login(&checked.site, Some(&user)).await.is_ok() {
        return Err(Reply::error(
            StatusCode::CONFLICT,
            "A login for this site and user already exists. Use /change to change its password.",
        ));
    }
    if let Some(id) = app.writes.open_for(Op::Create, host, &user) {
        return Err(busy(id));
    }
    log::event(json!({ "event": "request", "type": "create", "host": host, "entry": name, "reason": checked.reason }));

    let ask = Ask {
        title: "Agent wants to SAVE a new login".into(),
        prompt: prompt::compose(
            caller.label.as_deref(),
            host,
            &format!("new login {} ({})", prompt::name(&name), prompt::name(&user)),
            &checked.reason,
        ),
        style: "signal",
        wait: None,
        single_use: true,
        log: caller.tag(json!({ "type": "create", "host": host, "entry": name })),
    };
    approvals::request(app, Subject::new(caller, format!("create:{host}"), user.as_str()), ask).await.refusal()?;

    let password = new_password(app, &checked).await?;
    let write = PendingWrite {
        id: files::random_id(),
        op: Op::Create,
        status: Status::Pending,
        host: host.to_owned(),
        url: checked.site.origin.clone(),
        name: name.clone(),
        username: Some(user.clone()),
        entry_id: None,
        old_password: None,
        new_password: password.clone(),
        notes: None,
        created: log::timestamp(),
        caller: caller.label.clone(),
        scope: caller.scope.clone(),
        expires: Instant::now() + app.config.write_timeout,
    };
    let id = write.id.clone();
    app.writes.start(write)?;
    log::event(json!({ "event": "create_started", "write_id": id, "host": host, "entry": name }));
    Ok(Reply::ok(json!({
        "write_id": id,
        "name": name,
        "username": user,
        "password": password,
        "expires_in": app.config.write_timeout.as_secs(),
        "next": "Fill the site's sign-up form, then confirm (only if the site accepted it) or cancel with write_id.",
    })))
}

async fn save_to_vault(app: &App, write: &PendingWrite) -> Result<(), String> {
    match write.op {
        Op::Change => {
            let id = write.entry_id.as_deref().unwrap_or_default();
            app.vault.sync().await;
            let current = app.vault.get(id).await.ok_or("rbw could not read the item.")?;
            if current.password() != write.old_password.as_deref() || current.notes() != write.notes.as_deref() {
                return Err("The item changed in the vault after the request.".into());
            }
            app.vault.set_password(id, &write.new_password, write.notes.as_deref()).await?;
            let saved = app.vault.get(id).await;
            if saved.as_ref().and_then(|entry| entry.password()) != Some(write.new_password.as_str()) {
                return Err("rbw edit did not save the new password.".into());
            }
            Ok(())
        }
        Op::Create => {
            let user = write.username.as_deref().unwrap_or_default();
            app.vault.add_login(&write.name, user, &write.url, &write.new_password).await
        }
    }
}

pub async fn confirm(app: &Arc<App>, caller: &Caller, WriteId { write_id }: WriteId) -> Result<Reply, Reply> {
    let _one_at_a_time = app.writes.saving.lock().await;
    let mut write = app.writes.take(caller, &write_id)?;
    match save_to_vault(app, &write).await {
        Ok(()) => {
            let _ = fs::remove_file(app.writes.file(&write.id));
            log::event(
                json!({ "event": "saved", "write_id": write.id, "op": write.op, "host": write.host, "entry": write.name }),
            );
            Ok(Reply::ok(json!({ "ok": true, "saved": true })))
        }
        Err(message) => {
            app.writes.keep_as(&mut write, Status::SaveFailed);
            log::event(json!({ "event": "save_failed", "write_id": write.id, "host": write.host, "error": message }));
            notify_unsaved(app, &write, "could not be saved to Bitwarden").await;
            Err(Reply::new(
                StatusCode::BAD_GATEWAY,
                json!({ "error": message, "saved": false, "note": "The user was told. Do not try again." }),
            ))
        }
    }
}

pub async fn cancel(app: &Arc<App>, caller: &Caller, WriteId { write_id }: WriteId) -> Result<Reply, Reply> {
    let mut write = app.writes.take(caller, &write_id)?;
    app.writes.keep_as(&mut write, Status::Cancelled);
    log::event(json!({ "event": "cancelled", "write_id": write.id, "host": write.host, "entry": write.name }));
    Ok(Reply::ok(json!({ "ok": true, "saved": false })))
}

async fn notify_unsaved(app: &App, write: &PendingWrite, what: &str) {
    let op = match write.op {
        Op::Change => "password change",
        Op::Create => "new login",
    };
    app.hark
        .notify(&format!(
            "The {op} for {} ({}) {what}. The password is kept on the vault machine. Run 'agent-vault pending' to see it.",
            write.host,
            prompt::name(&write.name)
        ))
        .await;
}

/// After a start: marks the changes that the last run left open, and tells the person. Their
/// write IDs died with that run, so the agent can no longer confirm them.
pub async fn report_interrupted(app: Arc<App>) {
    let Ok(entries) = fs::read_dir(&app.writes.dir) else {
        return;
    };
    let mut sites = Vec::new();
    for path in entries.flatten().map(|entry| entry.path()) {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let Ok(mut write) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if write["status"] != "pending" {
            continue;
        }
        write["status"] = "interrupted".into();
        let Ok(text) = serde_json::to_string_pretty(&write) else {
            continue;
        };
        if files::write_private(&path, text.as_bytes()).is_ok() {
            sites.push(write["host"].as_str().unwrap_or("?").to_owned());
        }
    }
    if sites.is_empty() {
        return;
    }
    log::event(json!({ "event": "interrupted", "count": sites.len() }));
    app.hark
        .notify(&format!(
            "agent-vault restarted during {} unsaved change(s) ({}). Nothing was saved to Bitwarden. Run 'agent-vault pending' to see them.",
            sites.len(),
            sites.join(", ")
        ))
        .await;
}

/// Closes the changes that the agent did not confirm or cancel in time.
pub async fn expire_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(EXPIRY_CHECK);
    loop {
        tick.tick().await;
        for mut write in app.writes.take_expired() {
            app.writes.keep_as(&mut write, Status::Unconfirmed);
            log::event(
                json!({ "event": "unconfirmed", "write_id": write.id, "host": write.host, "entry": write.name }),
            );
            notify_unsaved(&app, &write, "was not confirmed by the agent").await;
        }
    }
}
