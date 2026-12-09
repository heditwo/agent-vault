//! Writing to the vault: a password change, a new login, or a TOTP key for a login. The broker
//! makes the password and fills it into the agent's browser tab itself (see `fill`): the agent
//! never gets it. The broker saves it to Bitwarden only after the agent confirms that the site
//! accepted it. Each change is on disk before the broker fills the password, so it cannot be
//! lost.
//!
//! A file in the pending directory is JSON. `id`, `op`, `status`, `host`, `url`, `name`,
//! `username`, `entry_id`, `created` and `caller` are plain, so `agent-vault pending` lists them
//! while the vault is locked. With `"sealed": true`, the fields in `SEALED_FIELDS` are encrypted
//! with the vault key (`Vault::seal`): other programs of the same user can read
//! the file, and only the unlocked broker can read the passwords. A file from an older broker
//! has them in clear text, and the broker seals it at the first unlock.

use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use rbw::api::UriMatchType;

use crate::{
    app::{self, App},
    approvals::{self, Ask, Caller, Subject},
    browse, files,
    fill::{self, FieldKind, Rule, Target, Values, Website},
    log, prompt,
    reply::Reply,
    secrets::given,
    site::Site,
    vault::{self, Edit, Entry, LookupError, Seen, Vault, VaultState},
};

const MIN_LENGTH: u32 = 12;
const MAX_LENGTH: u32 = 128;
const DEFAULT_LENGTH: u32 = 24;
const MAX_NAME: usize = 200;
const MAX_KEY: usize = 1000;
const EXPIRY_CHECK: Duration = Duration::from_secs(30);

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Change,
    Create,
    Totp,
}

impl Op {
    /// A change or a TOTP key for an existing item. Only one at a time for each item, because
    /// a save fails when the item changed after the request.
    fn edits_item(self) -> bool {
        matches!(self, Op::Change | Op::Totp)
    }
}

/// The state that `agent-vault pending` shows. A restart also writes `interrupted`.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Cancelled,
    SaveFailed,
    Unconfirmed,
    /// A lock ended the change. The pending file stays, so the person can read the new password.
    Locked,
}

/// The fields of a pending file that hold secrets.
const SEALED_FIELDS: [&str; 5] = ["old_password", "new_password", "notes", "old_totp", "new_totp"];

/// The secret values, encrypted with the vault key.
#[derive(Serialize, Clone, Default)]
struct Sealed {
    old_password: Option<String>,
    new_password: Option<String>,
    notes: Option<String>,
    old_totp: Option<String>,
    new_totp: Option<String>,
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
    #[serde(skip)]
    old_password: Option<String>,
    #[serde(skip)]
    new_password: Option<String>,
    #[serde(skip)]
    notes: Option<String>,
    #[serde(skip)]
    old_totp: Option<String>,
    #[serde(skip)]
    new_totp: Option<String>,
    created: String,
    caller: Option<String>,
    /// Made when the write starts, so a later status change does not need the vault unlocked.
    #[serde(flatten)]
    sealed: Sealed,
    #[serde(skip)]
    scope: String,
    #[serde(skip)]
    expires: Instant,
    /// The websites that the item had when the change started. A sync after the approval must
    /// not widen the fill.
    #[serde(skip)]
    websites: Vec<Website>,
}

impl PendingWrite {
    fn seal(&mut self, vault: &Vault) -> Result<(), String> {
        let seal = |value: &Option<String>| value.as_deref().map(|value| vault.seal(value)).transpose();
        self.sealed = Sealed {
            old_password: seal(&self.old_password)?,
            new_password: seal(&self.new_password)?,
            notes: seal(&self.notes)?,
            old_totp: seal(&self.old_totp)?,
            new_totp: seal(&self.new_totp)?,
        };
        Ok(())
    }

    fn record(&self) -> Result<String, serde_json::Error> {
        let mut record = serde_json::to_value(self)?;
        record["sealed"] = true.into();
        serde_json::to_string_pretty(&record)
    }
}

#[derive(Deserialize)]
pub struct WriteRequest {
    pub url: Option<String>,
    pub user: Option<String>,
    pub name: Option<String>,
    pub reason: Option<String>,
    pub length: Option<u32>,
    pub symbols: Option<bool>,
    /// A TOTP key to save with the login: save_new_login and save_totp only.
    pub totp: Option<String>,
    /// change_password and save_new_login: the fields to fill as soon as the write starts.
    pub fill: Option<Target>,
}

#[derive(Deserialize)]
pub struct WriteFill {
    pub write_id: String,
    pub fill: Target,
}

const CHANGE_FIELDS: [FieldKind; 4] =
    [FieldKind::Username, FieldKind::OldPassword, FieldKind::NewPassword, FieldKind::ConfirmPassword];
const CREATE_FIELDS: [FieldKind; 3] = [FieldKind::Username, FieldKind::Password, FieldKind::ConfirmPassword];

/// What a fill of an open write needs. The passwords are secrets.
struct Fillable {
    op: Op,
    url: String,
    username: Option<String>,
    old_password: Option<String>,
    new_password: Option<String>,
    websites: Vec<Website>,
}

#[derive(Deserialize)]
pub struct WriteId {
    pub write_id: String,
}

pub struct Writes {
    dir: PathBuf,
    open: Mutex<HashMap<String, PendingWrite>>,
    /// One save to Bitwarden at a time: a change reads the item and then writes all of it.
    saving: tokio::sync::Mutex<()>,
    /// Goes up at each lock, so a request can see that a lock came after it started.
    locks: AtomicU64,
}

impl Writes {
    pub fn new(dir: PathBuf) -> Self {
        Writes { dir, open: Mutex::default(), saving: tokio::sync::Mutex::new(()), locks: AtomicU64::new(0) }
    }

    /// Makes the directory and returns how many changes an earlier run left in it.
    pub fn prepare(&self) -> std::io::Result<usize> {
        files::create_private_dir(&self.dir)?;
        Ok(records(&self.dir).len())
    }

    /// Waits for a save that runs, and holds off the next one. A logout holds this while it clears
    /// the changes, so a change that it reports as deleted is not saved at the same time.
    pub async fn hold_saves(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.saving.lock().await
    }

    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn save_file(&self, write: &PendingWrite) -> std::io::Result<()> {
        files::replace_private(&self.file(&write.id), write.record()?.as_bytes())
    }

    fn keep_as(&self, write: &mut PendingWrite, status: Status) {
        write.status = status;
        if let Err(e) = self.save_file(write) {
            log::event(json!({ "event": "state_error", "write_id": write.id, "error": e.to_string() }));
        }
    }

    fn start(&self, vault: &Vault, mut write: PendingWrite) -> Result<(), Reply> {
        write.seal(vault).map_err(|_| Reply::vault_locked())?;
        self.save_file(&write).map_err(|e| {
            log::event(json!({ "event": "state_error", "error": e.to_string() }));
            Reply::error(StatusCode::INTERNAL_SERVER_ERROR, "Could not save the pending change.")
        })?;
        self.open.lock().unwrap().insert(write.id.clone(), write);
        Ok(())
    }

    /// An open write of this kind for the same item (`change`, `totp`) or user (`create`), with
    /// its scope. An item can have several saved hosts, so a change for an item matches on any
    /// host.
    fn open_for(&self, op: Op, host: &str, target: &str) -> Option<(String, String)> {
        let now = Instant::now();
        let open = self.open.lock().unwrap();
        open.values()
            .find(|w| {
                (w.op == op || (w.op.edits_item() && op.edits_item()))
                    && w.expires > now
                    && if op.edits_item() {
                        w.entry_id.as_deref() == Some(target)
                    } else {
                        w.host == host && w.username.as_deref() == Some(target)
                    }
            })
            .map(|w| (w.id.clone(), w.scope.clone()))
    }

    /// Only the caller that started a write can finish it. A write that a lock ended can still
    /// be cancelled.
    fn take(&self, caller: &Caller, id: &str, allow_locked: bool) -> Result<PendingWrite, Reply> {
        let mut open = self.open.lock().unwrap();
        match open.get(id) {
            Some(write) if write.expires > Instant::now() && write.scope == caller.scope => {
                if write.status == Status::Locked && !allow_locked {
                    return Err(locked_reply());
                }
                Ok(open.remove(id).unwrap())
            }
            _ => Err(Reply::error(
                StatusCode::NOT_FOUND,
                "No open change has this write_id for this session. It was finished, it expired, or another session started it.",
            )),
        }
    }

    /// The values of an open write for a fill. The write stays open. Only the caller that
    /// started it can fill it.
    fn fillable(&self, caller: &Caller, id: &str) -> Result<Fillable, Reply> {
        let open = self.open.lock().unwrap();
        match open.get(id) {
            Some(write) if write.expires > Instant::now() && write.scope == caller.scope => {
                if write.status == Status::Locked {
                    return Err(locked_reply());
                }
                Ok(Fillable {
                    op: write.op,
                    url: write.url.clone(),
                    username: write.username.clone(),
                    old_password: write.old_password.clone(),
                    new_password: write.new_password.clone(),
                    websites: write.websites.clone(),
                })
            }
            _ => Err(Reply::error(
                StatusCode::NOT_FOUND,
                "No open change has this write_id for this session. It was finished, it expired, or another session started it.",
            )),
        }
    }

    /// Ends every open write by a lock: the plain text secrets leave memory, and a fill or a
    /// confirm is refused. The sealed file stays, so the person can still read the new password.
    pub fn locked(&self) {
        let mut open = self.open.lock().unwrap();
        self.locks.fetch_add(1, Ordering::SeqCst);
        for write in open.values_mut().filter(|write| write.status == Status::Pending) {
            self.end_locked(write);
        }
    }

    fn locks(&self) -> u64 {
        self.locks.load(Ordering::SeqCst)
    }

    /// Ends one write by a lock, when the hook may have run before the write reached the map.
    fn end_one(&self, id: &str) {
        let mut open = self.open.lock().unwrap();
        if let Some(write) = open.get_mut(id).filter(|write| write.status == Status::Pending) {
            self.end_locked(write);
        }
    }

    fn end_locked(&self, write: &mut PendingWrite) {
        write.old_password = None;
        write.new_password = None;
        write.notes = None;
        write.old_totp = None;
        write.new_totp = None;
        self.keep_as(write, Status::Locked);
    }

    fn take_expired(&self) -> Vec<PendingWrite> {
        let now = Instant::now();
        let mut open = self.open.lock().unwrap();
        let ids: Vec<String> = open.values().filter(|w| w.expires <= now).map(|w| w.id.clone()).collect();
        ids.iter().filter_map(|id| open.remove(id)).collect()
    }
}

/// The write ID goes only to the session that started the open write: another session must not
/// learn it.
fn busy(open: (String, String), caller: &Caller) -> Reply {
    let mut body = json!({ "error": "A change for this item waits for confirm or cancel." });
    if open.1 == caller.scope {
        body["write_id"] = open.0.into();
    }
    Reply::new(StatusCode::CONFLICT, body)
}

/// A write that a lock ended. The pending file is sealed and stays, so the person can still read
/// the new password.
fn locked_reply() -> Reply {
    Reply::new(
        StatusCode::CONFLICT,
        json!({
            "error": "The vault was locked after this change started. The new password is in the pending file: the user can read it with 'agent-vault pending show', or start a new change.",
        }),
    )
}

struct Checked {
    site: Site,
    reason: String,
    length: u32,
    symbols: bool,
    totp: Option<String>,
}

fn check(request: &WriteRequest) -> Result<Checked, Reply> {
    const USAGE: &str = "Send 'url' (the site, an http or https URL) and 'reason'.";
    let reason = prompt::clean(request.reason.as_deref().unwrap_or(""), prompt::MAX_REASON);
    let site = Site::parse(request.url.as_deref().unwrap_or("")).filter(|_| !reason.is_empty());
    let Some(site) = site else {
        return Err(Reply::bad_request(USAGE));
    };
    let length = request.length.unwrap_or(DEFAULT_LENGTH);
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return Err(Reply::bad_request(&format!("'length' must be from {MIN_LENGTH} to {MAX_LENGTH}.")));
    }
    let totp = given(&request.totp).map(one_time_key).transpose()?;
    Ok(Checked { site, reason, length, symbols: request.symbols.unwrap_or(true), totp })
}

/// A TOTP key as Bitwarden saves it: a URL as it is, and a bare base32 key without spaces.
fn one_time_key(key: &str) -> Result<String, Reply> {
    if key.chars().count() > MAX_KEY || !prompt::is_plain(key) {
        return Err(Reply::bad_request("'totp' must be one line of at most 1000 characters."));
    }
    if key.starts_with("otpauth-migration:") {
        return Err(Reply::bad_request(
            "'totp' is the key of one account. Get the key of each account in an export with one_time_code.",
        ));
    }
    vault::totp(key).map_err(|e| Reply::bad_request(&format!("'totp': {e}")))?;
    if key.contains("://") {
        return Ok(key.to_owned());
    }
    Ok(key.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase())
}

/// The code for the new key, so the agent can give it to the site.
fn code_now(key: &str) -> Result<String, Reply> {
    vault::totp(key)
        .and_then(|totp| totp.generate_current().map_err(|_| "The system clock is wrong.".into()))
        .map_err(|e| Reply::error(StatusCode::INTERNAL_SERVER_ERROR, &e))
}

pub async fn change(app: &Arc<App>, caller: &Caller, request: WriteRequest) -> Result<Reply, Reply> {
    // A TOTP key goes only through save_totp, which has its own prompt.
    if request.totp.is_some() {
        return Err(Reply::bad_request(
            "change_password does not accept a TOTP key. Use save_totp to save a TOTP key.",
        ));
    }
    edit(app, caller, request, Op::Change).await
}

pub async fn set_totp(app: &Arc<App>, caller: &Caller, request: WriteRequest) -> Result<Reply, Reply> {
    if given(&request.totp).is_none() {
        return Err(Reply::bad_request("Send 'totp': the TOTP key to save."));
    }
    if request.fill.is_some() {
        return Err(Reply::bad_request("save_totp has no fill. Give the 'code' from the answer to the site."));
    }
    edit(app, caller, request, Op::Totp).await
}

/// The facts of a change prompt: what the approval gives that the item and the site do not say.
fn edit_facts(op: Op, has_password: bool, has_totp: bool) -> Vec<&'static str> {
    match op {
        Op::Totp if has_totp => vec![prompt::REPLACES_KEY],
        Op::Totp => Vec::new(),
        _ if has_password => vec![prompt::GIVES_CURRENT],
        _ => Vec::new(),
    }
}

/// What the prompt says about a change of an existing login: the title, the kind, the item and
/// the facts.
fn edit_ask(op: Op, entry: &Entry) -> (&'static str, &'static str, String, Vec<&'static str>) {
    let shown_user = prompt::name(entry.field("username").unwrap_or("no username"));
    let item = format!("{} ({shown_user})", prompt::name(entry.name()));
    let (title, kind) = match op {
        Op::Totp if entry.has_one_time_code() => ("Agent wants to REPLACE a TOTP key", "totp_replace"),
        Op::Totp => ("Agent wants to SAVE a TOTP key", "totp"),
        _ => ("Agent wants to CHANGE a password", "change"),
    };
    let has_password = entry.password().is_some_and(|password| !password.is_empty());
    (title, kind, item, edit_facts(op, has_password, entry.has_one_time_code()))
}

async fn edit(app: &Arc<App>, caller: &Caller, request: WriteRequest, op: Op) -> Result<Reply, Reply> {
    let checked = check(&request)?;
    if let Some(target) = &request.fill {
        target.validate(&CHANGE_FIELDS)?;
    }
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    app.vault.sync().await;
    let entry = app.vault.find_login(&checked.site, given(&request.user)).await?;
    let websites = app.vault.login_websites(entry.id()).await;
    let host = checked.site.host.as_str();
    let name = entry.name().to_owned();
    if let Some(open) = app.writes.open_for(op, host, entry.id()) {
        return Err(busy(open, caller));
    }
    if let Some(target) = &request.fill {
        let _place = app::fill_place(&app.fills)?;
        precheck(app, target, &login_rule(&checked.site, &websites)).await?;
    }
    let kind = if op == Op::Totp { "totp" } else { "change" };
    log::event(json!({ "event": "request", "type": kind, "host": host, "entry": name, "reason": checked.reason }));

    let (title, shown_kind, item, mut facts) = edit_ask(op, &entry);
    if !checked.site.is_encrypted() {
        facts.push(prompt::NOT_ENCRYPTED);
    }
    let ask = Ask {
        title: title.into(),
        shown: prompt::compose(shown_kind, caller.label.as_deref(), host, &item, &item, &checked.reason, &facts),
        single_use: true,
        log: caller.tag(json!({ "type": kind, "host": host, "entry": name })),
    };
    let saved = match op {
        Op::Totp => json!([entry.id(), checked.totp]),
        _ => json!([entry.id(), checked.length, checked.symbols]),
    };
    let subject = Subject::new(caller, format!("{kind}:{}", checked.site.target()), saved.to_string());
    let locks = app.writes.locks();
    approvals::request(app, subject, ask).await.refusal()?;
    // The vault can lock while the request waits for the person. The approvals already refuse an
    // answer that crossed a lock; the count also catches a lock and an unlock.
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }

    let new_password = (op == Op::Change).then(|| app.vault.generate_password(checked.length, checked.symbols));
    let code = checked.totp.as_deref().map(code_now).transpose()?;
    let write = PendingWrite {
        id: files::random_id(),
        op,
        status: Status::Pending,
        host: host.to_owned(),
        url: checked.site.origin.clone(),
        name: name.clone(),
        username: entry.username().map(str::to_owned),
        entry_id: Some(entry.id().to_owned()),
        old_password: entry.password().map(str::to_owned),
        new_password: new_password.clone(),
        notes: entry.notes().map(str::to_owned),
        old_totp: entry.one_time_key().map(str::to_owned),
        new_totp: checked.totp.clone(),
        created: log::timestamp(),
        caller: caller.label.clone(),
        sealed: Sealed::default(),
        scope: caller.scope.clone(),
        expires: Instant::now() + app.config.write_timeout,
        websites,
    };
    let id = write.id.clone();
    app.writes.start(&app.vault, write)?;
    // A lock can come between the approval and this point. The hook may have run before the write
    // reached the map, so end it here too.
    if app.writes.locks() != locks || !app.vault.is_unlocked().await {
        app.writes.end_one(&id);
        return Err(locked_reply());
    }
    log::event(json!({ "event": format!("{kind}_started"), "write_id": id, "host": host, "entry": name }));
    let mut started = json!({
        "write_id": id,
        "name": name,
        "username": entry.username(),
    });
    if let Some(code) = code {
        started["code"] = code.into();
    }
    started["expires_in"] = app.config.write_timeout.as_secs().into();
    started["next"] = match op {
        Op::Totp => "If the site asks for a code to turn on two-step login, give it 'code' and confirm only if it accepted the code. Else confirm now. Cancel with write_id if the site refused it.",
        _ if request.fill.is_some() => "Submit the form if 'submitted' is false, and look at the page. Then confirm (only if the site accepted it) or cancel with write_id.",
        _ => "Fill the site's change-password form with fill_write, then confirm (only if the site accepted it) or cancel with write_id.",
    }
    .into();
    started_with_fill(app, caller, &id, started, request.fill).await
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
    if let Some(target) = &request.fill {
        target.validate(&CREATE_FIELDS)?;
    }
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
    if matches!(app.vault.find_login(&checked.site, Some(&user)).await, Ok(_) | Err(LookupError::NeedsMasterPassword)) {
        return Err(Reply::error(
            StatusCode::CONFLICT,
            "A login for this site and user already exists. Use change_password to change its password.",
        ));
    }
    if let Some(open) = app.writes.open_for(Op::Create, host, &user) {
        return Err(busy(open, caller));
    }
    if let Some(target) = &request.fill {
        let _place = app::fill_place(&app.fills)?;
        precheck(app, target, &new_login_rule(&checked.site)).await?;
    }
    log::event(json!({ "event": "request", "type": "create", "host": host, "entry": name, "reason": checked.reason }));

    let item = format!("{} ({})", prompt::name(&name), prompt::name(&user));
    let mut facts = Vec::new();
    if checked.totp.is_some() {
        facts.push(prompt::SAVES_KEY);
    }
    if !checked.site.is_encrypted() {
        facts.push(prompt::NOT_ENCRYPTED);
    }
    let ask = Ask {
        title: "Agent wants to SAVE a new login".into(),
        shown: prompt::compose(
            "create",
            caller.label.as_deref(),
            host,
            &format!("new login {item}"),
            &item,
            &checked.reason,
            &facts,
        ),
        single_use: true,
        log: caller.tag(json!({ "type": "create", "host": host, "entry": name })),
    };
    let saved = json!([user, name, checked.totp, checked.length, checked.symbols]);
    let subject = Subject::new(caller, format!("create:{}", checked.site.origin), saved.to_string());
    let locks = app.writes.locks();
    approvals::request(app, subject, ask).await.refusal()?;
    // The vault can lock while the request waits for the person. The approvals already refuse an
    // answer that crossed a lock; the count also catches a lock and an unlock.
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }

    let password = app.vault.generate_password(checked.length, checked.symbols);
    let code = checked.totp.as_deref().map(code_now).transpose()?;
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
        new_password: Some(password.clone()),
        notes: None,
        old_totp: None,
        new_totp: checked.totp.clone(),
        created: log::timestamp(),
        caller: caller.label.clone(),
        sealed: Sealed::default(),
        scope: caller.scope.clone(),
        expires: Instant::now() + app.config.write_timeout,
        websites: Vec::new(),
    };
    let id = write.id.clone();
    app.writes.start(&app.vault, write)?;
    // A lock can come between the approval and this point. The hook may have run before the write
    // reached the map, so end it here too.
    if app.writes.locks() != locks || !app.vault.is_unlocked().await {
        app.writes.end_one(&id);
        return Err(locked_reply());
    }
    log::event(json!({ "event": "create_started", "write_id": id, "host": host, "entry": name }));
    let mut started = json!({
        "write_id": id,
        "name": name,
        "username": user,
    });
    if let Some(code) = code {
        started["code"] = code.into();
    }
    started["expires_in"] = app.config.write_timeout.as_secs().into();
    started["next"] = if request.fill.is_some() {
        "Submit the form if 'submitted' is false, and look at the page. Then confirm (only if the site accepted it) or cancel with write_id."
    } else {
        "Fill the site's sign-up form with fill_write, then confirm (only if the site accepted it) or cancel with write_id."
    }
    .into();
    started_with_fill(app, caller, &id, started, request.fill).await
}

/// A change of a login: the site of the request, and the websites that the item had when the
/// change started. A sync after the approval must not add a website to this fill. The match type
/// `Host` compares only the scheme, the host and a named port, so the path does not count.
fn login_rule(site: &Site, websites: &[Website]) -> Rule {
    Rule::Login {
        site: Website { uri: site.origin.clone(), match_type: Some(UriMatchType::Host) },
        websites: websites.to_vec(),
    }
}

/// A new login has no item yet: the origin of the request is its only website.
fn new_login_rule(site: &Site) -> Rule {
    let website = Website { uri: site.origin.clone(), match_type: Some(UriMatchType::Host) };
    Rule::Login { site: website.clone(), websites: vec![website] }
}

async fn precheck(app: &App, target: &Target, rule: &Rule) -> Result<(), Reply> {
    let program = browse::program(app.config.browse.as_deref());
    fill::precheck(program.as_deref(), target, rule, None).await.map(|_| ()).map_err(|failure| failure.reply())
}

/// The answer to a started write, with the result of its first fill. A failed fill keeps the
/// write open, so the answer also has its write_id.
async fn started_with_fill(
    app: &Arc<App>,
    caller: &Caller,
    id: &str,
    started: Value,
    target: Option<Target>,
) -> Result<Reply, Reply> {
    let Some(target) = target else {
        return Ok(Reply::ok(started));
    };
    let filled = fill_open(app, caller, id, &target).await;
    let failed = filled.is_err();
    let (Ok(mut reply) | Err(mut reply)) = filled;
    if failed {
        reply.body["next"] =
            "The write is open. Follow the hint, then call fill_write with write_id. Cancel with write_id if you cannot fill the form."
                .into();
    }
    if let (Value::Object(body), Value::Object(started)) = (&mut reply.body, started) {
        for (key, value) in started {
            body.entry(key).or_insert(value);
        }
    }
    if reply.status.is_success() { Ok(reply) } else { Err(reply) }
}

/// Fills the passwords of an open write into the agent's tab. Needs no new approval: the write
/// was approved, and only its own session can fill it.
pub async fn fill_write(app: &Arc<App>, caller: &Caller, request: WriteFill) -> Result<Reply, Reply> {
    fill_open(app, caller, &request.write_id, &request.fill).await
}

async fn fill_open(app: &Arc<App>, caller: &Caller, id: &str, target: &Target) -> Result<Reply, Reply> {
    let write = app.writes.fillable(caller, id)?;
    let invalid_site = || Reply::error(StatusCode::INTERNAL_SERVER_ERROR, "The saved site of this write is not valid.");
    let (allowed, rule): (&[FieldKind], Rule) = match write.op {
        Op::Change => {
            let Some(site) = Site::parse(&write.url) else { return Err(invalid_site()) };
            (&CHANGE_FIELDS, login_rule(&site, &write.websites))
        }
        Op::Create => {
            let Some(site) = Site::parse(&write.url) else { return Err(invalid_site()) };
            (&CREATE_FIELDS, new_login_rule(&site))
        }
        Op::Totp => return Err(Reply::bad_request("A TOTP key has no fill. Give the 'code' to the site.")),
    };
    target.validate(allowed)?;
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    let new = write.new_password.as_deref();
    let values = Values::new()
        .with(FieldKind::Username, write.username.as_deref())
        .with(FieldKind::OldPassword, write.old_password.as_deref())
        .with(FieldKind::NewPassword, new)
        .with(FieldKind::Password, new)
        .with(FieldKind::ConfirmPassword, new);
    // The vault can lock while this call waits for a free place.
    let _place = app::wait_fill_place(&app.fills).await;
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    let program = browse::program(app.config.browse.as_deref());
    let outcome = fill::run(program.as_deref(), target, &rule, &values).await;
    let mut line = json!({ "event": "write_filled", "write_id": id, "op": write.op });
    if let Err(failure) = &outcome {
        line["event"] = "write_fill_failed".into();
        line["error"] = failure.code.as_str().into();
        line["step"] = failure.body()["step"].clone();
    }
    log::event(caller.tag(line));
    let reply = fill::reply(&outcome, &values, json!({ "write_id": id }));
    if reply.status.is_success() { Ok(reply) } else { Err(reply) }
}

async fn save_to_vault(app: &App, write: &PendingWrite) -> Result<(), String> {
    match write.op {
        Op::Change | Op::Totp => {
            let id = write.entry_id.as_deref().unwrap_or_default();
            let seen = Seen {
                password: write.old_password.as_deref(),
                notes: write.notes.as_deref(),
                totp: write.old_totp.as_deref(),
            };
            let edit = Edit { password: write.new_password.as_deref(), totp: write.new_totp.as_deref() };
            app.vault.update_login(id, &seen, &edit).await?;
            // The server accepted the change. A failed sync only means that it cannot be checked.
            if app.vault.try_sync().await.is_ok() {
                let saved = app.vault.get(id).await;
                let kept = |field: &str, wanted: Option<&str>| {
                    wanted.is_none() || saved.as_ref().and_then(|entry| entry.field(field)) == wanted
                };
                if !kept("password", edit.password) || !kept("totp", edit.totp) {
                    return Err("The server did not keep the change.".into());
                }
            }
            Ok(())
        }
        Op::Create => {
            let user = write.username.as_deref().unwrap_or_default();
            let password = write.new_password.as_deref().unwrap_or_default();
            app.vault.add_login(&write.name, user, &write.url, password, write.new_totp.as_deref()).await?;
            app.vault.sync().await;
            Ok(())
        }
    }
}

pub async fn confirm(app: &Arc<App>, caller: &Caller, WriteId { write_id }: WriteId) -> Result<Reply, Reply> {
    let _one_at_a_time = app.writes.saving.lock().await;
    let mut write = app.writes.take(caller, &write_id, false)?;
    // A locked vault saves nothing. The write stays open for cancel and for the person's pending
    // file, but this lock ends it.
    if !app.vault.is_unlocked().await {
        app.writes.end_locked(&mut write);
        app.writes.open.lock().unwrap().insert(write.id.clone(), write);
        return Err(Reply::vault_locked());
    }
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
    let mut write = app.writes.take(caller, &write_id, true)?;
    app.writes.keep_as(&mut write, Status::Cancelled);
    log::event(json!({ "event": "cancelled", "write_id": write.id, "host": write.host, "entry": write.name }));
    Ok(Reply::ok(json!({ "ok": true, "saved": false })))
}

/// The notice for a change that a lock ended. The pending file keeps the new password.
fn locked_notice(write: &PendingWrite) -> String {
    format!(
        "The change of {} for {} ended when the vault locked. Run 'agent-vault pending' to see it.",
        prompt::name(&write.name),
        write.host
    )
}

async fn notify_unsaved(app: &App, write: &PendingWrite, what: &str) {
    let (op, secret) = match write.op {
        Op::Change => ("password change", "password"),
        Op::Create => ("new login", "password"),
        Op::Totp => ("TOTP key", "key"),
    };
    app.devices.notify(&format!(
        "The {op} for {} ({}) {what}. The broker keeps the {secret}, encrypted. Run 'agent-vault pending' to see it.",
        write.host,
        prompt::name(&write.name)
    ));
}

/// The site of a write as `pending show` names it. An older file has the URL of the agent,
/// which can name another host before an `@`; the origin is the host that the prompt showed.
fn shown_url(url: &str) -> String {
    Site::parse(url).map_or_else(|| url.to_owned(), |site| site.origin)
}

/// The pending files and their contents. A file that is not JSON is not a change.
fn records(dir: &std::path::Path) -> Vec<(PathBuf, Value)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut records: Vec<(PathBuf, Value)> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "json"))
        .filter_map(|path| {
            let record = serde_json::from_str::<Value>(&fs::read_to_string(&path).ok()?).ok()?;
            record.is_object().then_some((path, record))
        })
        .collect();
    records.sort_by(|(_, a), (_, b)| a["created"].as_str().cmp(&b["created"].as_str()));
    records
}

fn write_record(path: &std::path::Path, record: &Value) -> std::io::Result<()> {
    files::replace_private(path, serde_json::to_string_pretty(record)?.as_bytes())
}

/// A write ID: 24 hexadecimal characters. Nothing else can name a file.
fn is_write_id(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Writes {
    /// The changes that were not saved, without their secrets.
    pub fn list(&self) -> Vec<Value> {
        const SHOWN: [&str; 9] = ["id", "op", "status", "host", "url", "name", "username", "created", "caller"];
        records(&self.dir)
            .into_iter()
            .map(|(_, record)| {
                SHOWN
                    .iter()
                    .map(|field| {
                        let value = if *field == "url" {
                            record[*field].as_str().map_or_else(|| record[*field].clone(), |url| shown_url(url).into())
                        } else {
                            record[*field].clone()
                        };
                        ((*field).to_owned(), value)
                    })
                    .collect()
            })
            .collect()
    }

    /// One change with its passwords. Needs the vault unlocked.
    pub fn show(&self, vault: &Vault, id: &str) -> Result<Value, Reply> {
        let not_found =
            || Reply::error(StatusCode::NOT_FOUND, "No pending change has this ID. See 'agent-vault pending'.");
        if !is_write_id(id) {
            return Err(not_found());
        }
        let text = fs::read_to_string(self.file(id)).map_err(|_| not_found())?;
        let mut record: Value = serde_json::from_str(&text).map_err(|_| not_found())?;
        if record["sealed"] == true {
            for field in SEALED_FIELDS {
                if let Some(sealed) = record[field].as_str() {
                    let opened = vault.open_sealed(sealed).map_err(|e| {
                        Reply::error(StatusCode::INTERNAL_SERVER_ERROR, &format!("The {field} does not decrypt: {e}"))
                    })?;
                    record[field] = opened.into();
                }
            }
        }
        if let Some(url) = record["url"].as_str() {
            record["url"] = shown_url(url).into();
        }
        if let Some(record) = record.as_object_mut() {
            record.remove("sealed");
        }
        Ok(record)
    }

    /// Deletes one change, or all with `None`, and ends them in memory. Returns how many it
    /// deleted.
    pub fn clear(&self, id: Option<&str>) -> Result<usize, Reply> {
        let paths: Vec<PathBuf> = match id {
            Some(id) if is_write_id(id) && self.file(id).is_file() => vec![self.file(id)],
            Some(_) => {
                return Err(Reply::error(
                    StatusCode::NOT_FOUND,
                    "No pending change has this ID. See 'agent-vault pending'.",
                ));
            }
            None => records(&self.dir).into_iter().map(|(path, _)| path).collect(),
        };
        // End the changes first: a file that cannot be deleted then leaves no fillable change.
        {
            let mut open = self.open.lock().unwrap();
            match id {
                Some(id) => {
                    open.remove(id);
                }
                None => open.clear(),
            }
        }
        let mut deleted = 0;
        for path in paths {
            match fs::remove_file(&path) {
                Ok(()) => deleted += 1,
                Err(e) => {
                    return Err(Reply::error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Cannot delete a change: {e}"),
                    ));
                }
            }
        }
        log::event(json!({ "event": "pending_cleared", "count": deleted }));
        Ok(deleted)
    }

    /// Encrypts the secrets of the files that an older broker wrote in clear text. Returns how
    /// many files it sealed.
    fn seal_old_files(&self, vault: &Vault) -> usize {
        let mut sealed = 0;
        for (path, mut record) in records(&self.dir) {
            if record["sealed"] == true {
                continue;
            }
            let mut failed = false;
            for field in SEALED_FIELDS {
                if let Some(clear) = record[field].as_str() {
                    match vault.seal(clear) {
                        Ok(value) => record[field] = value.into(),
                        Err(_) => failed = true,
                    }
                }
            }
            record["sealed"] = true.into();
            if !failed && write_record(&path, &record).is_ok() {
                sealed += 1;
            }
        }
        sealed
    }
}

/// After a start: tells the person about the changes that the last run left open, then seals
/// the files of an older broker at the first unlock.
pub async fn after_start(app: Arc<App>) {
    report_interrupted(&app).await;
    let mut changes = app.vault.changes();
    while app.vault.state().await != VaultState::Unlocked {
        if changes.changed().await.is_err() {
            return;
        }
    }
    let sealed = app.writes.seal_old_files(&app.vault);
    if sealed > 0 {
        log::event(json!({ "event": "pending_sealed", "count": sealed }));
    }
}

/// Marks the changes that the last run left open, and tells the person. Their write IDs died
/// with that run, so the agent can no longer confirm them.
async fn report_interrupted(app: &App) {
    let mut sites = Vec::new();
    for (path, mut write) in records(&app.writes.dir) {
        if write["status"] != "pending" {
            continue;
        }
        write["status"] = "interrupted".into();
        if write_record(&path, &write).is_ok() {
            sites.push(write["host"].as_str().unwrap_or("?").to_owned());
        }
    }
    if sites.is_empty() {
        return;
    }
    log::event(json!({ "event": "interrupted", "count": sites.len() }));
    app.devices.notify(&format!(
        "agent-vault restarted during {} unsaved change(s) ({}). Nothing was saved to Bitwarden. Run 'agent-vault pending' to see them.",
        sites.len(),
        sites.join(", ")
    ));
}

/// Closes the changes that the agent did not confirm or cancel in time.
pub async fn expire_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(EXPIRY_CHECK);
    loop {
        tick.tick().await;
        for mut write in app.writes.take_expired() {
            if write.status == Status::Locked {
                log::event(json!({ "event": "locked_write_expired", "write_id": write.id }));
                app.devices.notify(&locked_notice(&write));
                continue;
            }
            app.writes.keep_as(&mut write, Status::Unconfirmed);
            log::event(
                json!({ "event": "unconfirmed", "write_id": write.id, "host": write.host, "entry": write.name }),
            );
            notify_unsaved(&app, &write, "was not confirmed by the agent").await;
        }
    }
}
