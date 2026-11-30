//! Who may get what: a request becomes a prompt on the phone and the paired desktops, and an
//! approval becomes a grant for one caller, one site and one vault item.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{app::App, files, log, prompt::Shown, reply::Reply};

/// A single-use approval must wait a little: the agent may be in its 202 retry loop when the
/// person approves.
const CLAIM_WINDOW: Duration = Duration::from_secs(120);

/// A person reads a few prompts at a time. More only hide the one that matters, and make the
/// list larger than an app can read.
const MAX_OPEN_PER_CALLER: usize = 3;
const MAX_OPEN: usize = 8;

const APPROVED: &str = "approved";
const DENIED: &str = "denied";
const EXPIRED: &str = "expired";
/// What the waiting requests get when a lock ends their prompt. The history shows `denied`.
const LOCKED: &str = "locked";
const BY_LOCK: &str = "vault lock";

/// Who asks. Approvals of one scope are not valid for another.
#[derive(Clone)]
pub struct Caller {
    pub scope: String,
    /// Shown at the start of the prompt, for example `diamondcatz …4f2a`.
    pub label: Option<String>,
}

impl Caller {
    pub fn http() -> Self {
        Caller { scope: "http".into(), label: None }
    }

    /// Adds the caller's label to a log line.
    pub fn tag(&self, mut line: Value) -> Value {
        if let Some(label) = &self.label {
            line["caller"] = label.clone().into();
        }
        line
    }
}

/// What one approval covers.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    scope: String,
    target: String,
    item: String,
    /// What the prompt shows, except the caller and the reason. `request` sets it, so two
    /// requests that show different prompts never share one.
    shown: String,
}

impl Subject {
    /// `target` is the operation, the scheme and the host. `item` is the vault item, and for a
    /// write also each value that changes what is saved.
    pub fn new(caller: &Caller, target: impl Into<String>, item: impl Into<String>) -> Self {
        Subject { scope: caller.scope.clone(), target: target.into(), item: item.into(), shown: String::new() }
    }
}

pub struct Ask {
    pub title: String,
    pub shown: Shown,
    pub single_use: bool,
    pub log: Value,
}

pub enum Approval {
    Granted,
    /// The person did not answer yet. The agent sends the same request again.
    Waiting,
    /// Another request used the single-use approval first.
    AlreadyUsed,
    /// Denied, expired, or not delivered: the status that the history shows.
    Refused(String),
    /// No device is paired, so no person can see the prompt.
    NobodyToAsk,
    /// The vault locked while the request waited.
    Locked,
    /// Too many prompts wait for the person.
    TooMany,
}

impl Approval {
    /// The answer for the agent when the request does not continue.
    pub fn refusal(self) -> Result<(), Reply> {
        match self {
            Approval::Granted => Ok(()),
            Approval::Waiting => Err(Reply::new(
                StatusCode::ACCEPTED,
                json!({ "status": "pending", "retry": "Send the same request again to keep waiting." }),
            )),
            Approval::AlreadyUsed => Err(Reply::new(
                StatusCode::FORBIDDEN,
                json!({ "status": "used", "error": "This one-use approval was already used. Send a new request." }),
            )),
            Approval::Refused(status) => {
                let error = if status == EXPIRED {
                    "The request expired: the user did not answer in time. Ask again only if the user says so."
                } else {
                    "The user denied this request."
                };
                Err(Reply::new(StatusCode::FORBIDDEN, json!({ "status": status, "error": error })))
            }
            Approval::NobodyToAsk => Err(Reply::error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Nobody can approve this request: no device is paired. Ask the user to pair the iPhone app or the desktop app with 'agent-vault device add'.",
            )),
            Approval::Locked => Err(Reply::vault_locked()),
            Approval::TooMany => Err(Reply::error(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests wait for the user. Wait for an answer to one of them, then send this request again.",
            )),
        }
    }
}

/// The final status of a prompt and the name of the device that gave it, or empty.
pub type Answer = (String, String);

struct Grant {
    until: Instant,
    uses_left: Option<u32>,
}

type Waiter = watch::Receiver<Option<String>>;

struct Open {
    waiter: Waiter,
    /// Ends the prompt when the vault locks.
    stop: CancellationToken,
}

#[derive(Default)]
struct State {
    grants: HashMap<Subject, Grant>,
    open: HashMap<Subject, Open>,
    /// Goes up at each lock. A prompt makes a grant only if no lock came after it opened, also
    /// when an unlock came after the lock.
    locks: u64,
}

impl State {
    fn take(&mut self, subject: &Subject) -> bool {
        let Some(grant) = self.grants.get_mut(subject) else {
            return false;
        };
        let valid = grant.until > Instant::now();
        let used_up = match grant.uses_left.as_mut() {
            Some(uses) if valid => {
                *uses -= 1;
                *uses == 0
            }
            _ => !valid,
        };
        if used_up {
            self.grants.remove(subject);
        }
        valid
    }
}

#[derive(Default)]
pub struct Approvals {
    state: Mutex<State>,
}

impl Approvals {
    pub fn revoke_all(&self) {
        self.state.lock().unwrap().grants.clear();
    }

    /// The keys of the vault left memory. Ends the open prompts: an answer that comes later
    /// gives nothing.
    pub fn locked(&self) {
        let mut state = self.state.lock().unwrap();
        state.locks += 1;
        state.grants.clear();
        for open in state.open.values() {
            open.stop.cancel();
        }
    }
}

/// The prompt as the person sees it, without the caller (the subject has its scope) and the
/// reason (a new reason for the same thing may use an approval).
fn shown_key(ask: &Ask) -> String {
    let parts = &ask.shown.parts;
    json!([ask.title, parts.kind, parts.host, parts.item, parts.facts]).to_string()
}

/// Returns at once when a grant covers the subject. If not, joins the open prompt for it or
/// opens one, and waits for the answer for at most the configured request time.
pub async fn request(app: &Arc<App>, mut subject: Subject, ask: Ask) -> Approval {
    subject.shown = shown_key(&ask);
    // Read before the check of the vault: a lock after the check makes the count differ.
    let locks = app.approvals.state.lock().unwrap().locks;
    if !app.vault.is_unlocked().await {
        return Approval::Locked;
    }
    // Without this, the prompt waits for its full time and then expires.
    let nobody_to_ask = app.devices.paired().is_empty();
    let mut answered = {
        let mut state = app.approvals.state.lock().unwrap();
        if state.locks != locks {
            return Approval::Locked;
        }
        if state.take(&subject) {
            app.history.record(&ask.title, &ask.shown, APPROVED, "earlier approval");
            return Approval::Granted;
        }
        if nobody_to_ask {
            log::event(json!({ "event": "nobody_to_ask", "hint": "Run 'agent-vault device add'." }));
            return Approval::NobodyToAsk;
        }
        if let Some(open) = state.open.get(&subject) {
            open.waiter.clone()
        } else {
            let from_caller = state.open.keys().filter(|open| open.scope == subject.scope).count();
            if from_caller >= MAX_OPEN_PER_CALLER || state.open.len() >= MAX_OPEN {
                let mut line = ask.log;
                line["event"] = "too_many_prompts".into();
                log::event(line);
                return Approval::TooMany;
            }
            let (sender, waiter) = watch::channel(None);
            let stop = CancellationToken::new();
            state.open.insert(subject.clone(), Open { waiter: waiter.clone(), stop: stop.clone() });
            tokio::spawn(run_prompt(app.clone(), subject.clone(), sender, ask, locks, stop));
            waiter
        }
    };
    let waited = tokio::time::timeout(app.config.wait, answered.wait_for(Option::is_some)).await;
    let Some(status) = waited.ok().and_then(Result::ok).and_then(|status| status.clone()) else {
        return Approval::Waiting;
    };
    if status == LOCKED {
        return Approval::Locked;
    }
    if status != APPROVED {
        return Approval::Refused(status);
    }
    let mut state = app.approvals.state.lock().unwrap();
    if state.locks != locks {
        Approval::Locked
    } else if state.take(&subject) {
        Approval::Granted
    } else {
        Approval::AlreadyUsed
    }
}

/// `locks` is the lock count when the prompt opened.
async fn run_prompt(
    app: Arc<App>,
    subject: Subject,
    answered: watch::Sender<Option<String>>,
    ask: Ask,
    locks: u64,
    stop: CancellationToken,
) {
    let (id, (mut status, mut by)) = ask_person(&app, &ask, &stop).await;
    let locked = {
        let mut state = app.approvals.state.lock().unwrap();
        let locked = state.locks != locks;
        if locked {
            (status, by) = (DENIED.to_owned(), BY_LOCK.to_owned());
        }
        if status == APPROVED {
            let now = Instant::now();
            state.grants.retain(|_, grant| grant.until > now);
            let grant = if ask.single_use {
                Grant { until: now + CLAIM_WINDOW, uses_left: Some(1) }
            } else {
                Grant { until: now + app.config.grant, uses_left: None }
            };
            state.grants.insert(subject.clone(), grant);
        }
        state.open.remove(&subject);
        locked
    };
    app.devices.close(&id, &status, &by);
    app.history.record(&ask.title, &ask.shown, &status, &by);
    let mut line = ask.log;
    line["event"] = "decision".into();
    line["status"] = status.clone().into();
    if locked {
        line["by"] = BY_LOCK.into();
    }
    log::event(line);
    answered.send_replace(Some(if locked { LOCKED.to_owned() } else { status }));
}

/// Sends the prompt to the paired devices: the iPhone app gets it as a push, the desktop app
/// in its list. The first answer wins. Returns the ID of the prompt and the answer.
async fn ask_person(app: &App, ask: &Ask, stop: &CancellationToken) -> (String, Answer) {
    let wait = app.config.prompt;
    let id = files::random_id();
    let answer = app.devices.open(&id, &ask.title, &ask.shown, wait);
    let answer = tokio::select! {
        answer = tokio::time::timeout(wait, answer) => match answer {
            Ok(Ok(answer)) => answer,
            _ => (EXPIRED.to_owned(), String::new()),
        },
        () = stop.cancelled() => (DENIED.to_owned(), BY_LOCK.to_owned()),
    };
    (id, answer)
}
