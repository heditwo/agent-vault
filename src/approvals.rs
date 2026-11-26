//! Who may get what: a request becomes a prompt on the phone and the paired desktops, and an
//! approval becomes a grant for one caller, one site and one vault item.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};

use crate::{
    app::App,
    files,
    hark::{PhoneAnswer, Prompt},
    log, pairing,
    reply::Reply,
};

/// A single-use approval must wait a little: the agent may be in its 202 retry loop when the
/// person approves.
const CLAIM_WINDOW: Duration = Duration::from_secs(120);

const APPROVED: &str = "approved";
const DENIED: &str = "denied";
const EXPIRED: &str = "expired";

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
}

impl Subject {
    /// `target` is the site, with the operation in front when it is not a read.
    pub fn new(caller: &Caller, target: impl Into<String>, item: impl Into<String>) -> Self {
        Subject { scope: caller.scope.clone(), target: target.into(), item: item.into() }
    }
}

pub struct Ask {
    pub title: String,
    pub prompt: String,
    pub style: &'static str,
    /// How long the prompt waits. `None` is the configured prompt time.
    pub wait: Option<Duration>,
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
    /// The broker has no Hark token and no paired device, so no person can see the prompt.
    NobodyToAsk,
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
            Approval::Refused(status) => Err(Reply::new(
                StatusCode::FORBIDDEN,
                json!({ "status": status, "error": "The user did not approve this request." }),
            )),
            Approval::NobodyToAsk => Err(Reply::error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Nobody can approve this request: the broker has no Hark token and no paired device. Ask the user to run 'agent-vault hark-token' and restart the broker.",
            )),
        }
    }
}

/// The final status of a prompt and who gave it (`phone`, a device name, or empty).
pub type Answer = (String, String);

struct Grant {
    until: Instant,
    uses_left: Option<u32>,
}

type Waiter = watch::Receiver<Option<String>>;

#[derive(Default)]
struct State {
    grants: HashMap<Subject, Grant>,
    open: HashMap<Subject, Waiter>,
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
}

/// Returns at once when a grant covers the subject. If not, joins the open prompt for it or
/// opens one, and waits for the answer for at most the configured request time.
pub async fn request(app: &Arc<App>, subject: Subject, ask: Ask) -> Approval {
    // Without this, the prompt waits for its full time and then expires.
    let nobody_to_ask = !app.hark.has_token() && pairing::names(&app.config.data_dir).is_empty();
    let mut answered = {
        let mut state = app.approvals.state.lock().unwrap();
        if state.take(&subject) {
            app.history.record(&ask.title, &ask.prompt, APPROVED, "earlier approval");
            return Approval::Granted;
        }
        if nobody_to_ask {
            log::event(json!({ "event": "nobody_to_ask", "hint": "Run 'agent-vault hark-token'." }));
            return Approval::NobodyToAsk;
        }
        match state.open.get(&subject).cloned() {
            Some(waiter) => waiter,
            None => {
                let (sender, waiter) = watch::channel(None);
                state.open.insert(subject.clone(), waiter.clone());
                tokio::spawn(run_prompt(app.clone(), subject.clone(), sender, ask));
                waiter
            }
        }
    };
    let waited = tokio::time::timeout(app.config.wait, answered.wait_for(Option::is_some)).await;
    let Some(status) = waited.ok().and_then(Result::ok).and_then(|status| status.clone()) else {
        return Approval::Waiting;
    };
    if status != APPROVED {
        return Approval::Refused(status);
    }
    if app.approvals.state.lock().unwrap().take(&subject) { Approval::Granted } else { Approval::AlreadyUsed }
}

async fn run_prompt(app: Arc<App>, subject: Subject, answered: watch::Sender<Option<String>>, ask: Ask) {
    let status = decide(&app, &ask).await;
    {
        let mut state = app.approvals.state.lock().unwrap();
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
    }
    let mut line = ask.log;
    line["event"] = "decision".into();
    line["status"] = status.clone().into();
    log::event(line);
    answered.send_replace(Some(status));
}

/// Shows the prompt, waits for the answer, and records it in the history. Returns the status.
pub async fn decide(app: &App, ask: &Ask) -> String {
    let (status, by) = ask_person(app, ask).await;
    app.history.record(&ask.title, &ask.prompt, &status, &by);
    status
}

/// Waits for a paired desktop. Never completes without an answer, so it is safe to wait on it
/// again after the request closed on the desktop side.
async fn desktop_answer(waiting: &mut Option<oneshot::Receiver<Answer>>) -> Answer {
    if let Some(receiver) = waiting.as_mut() {
        if let Ok(answer) = receiver.await {
            return answer;
        }
        *waiting = None;
    }
    std::future::pending().await
}

/// Sends the prompt to the phone and to the paired desktops. The first answer wins, and the
/// prompt closes on the other side.
async fn ask_person(app: &App, ask: &Ask) -> Answer {
    let wait = ask.wait.unwrap_or(app.config.prompt);
    let deadline = tokio::time::Instant::now() + wait;
    let item = files::random_id();
    let mut on_desktop = Some(app.devices.open(&item, &ask.title, &ask.prompt, wait));
    let interaction = Mutex::new(None);
    let prompt = Prompt { title: &ask.title, text: &ask.prompt, style: ask.style, wait };
    let on_phone = app.hark.ask(&prompt, &interaction);
    tokio::pin!(on_phone);

    let answer = tokio::select! {
        phone = &mut on_phone => match phone {
            Ok(PhoneAnswer::Status(status)) => {
                let by = if matches!(status.as_str(), APPROVED | DENIED) { "phone" } else { "" };
                (status, by.to_owned())
            }
            not_on_phone => {
                if let Err(message) = not_on_phone {
                    let mut line = ask.log.clone();
                    line["event"] = "hark_error".into();
                    line["error"] = message.into();
                    log::event(line);
                }
                // Hark failed or no phone has the prompt. A paired desktop can still answer.
                tokio::time::timeout_at(deadline, desktop_answer(&mut on_desktop))
                    .await
                    .unwrap_or_else(|_| (EXPIRED.to_owned(), String::new()))
            }
        },
        answer = desktop_answer(&mut on_desktop) => {
            let interaction = interaction.lock().unwrap().clone();
            if let Some(interaction) = interaction {
                app.hark.cancel(&interaction).await;
            }
            answer
        }
    };
    app.devices.close(&item);
    answer
}
