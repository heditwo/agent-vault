//! Reading from the vault: a login, a card, or an identity, after the person approves.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;

use crate::{
    app::App,
    approvals::{self, Ask, Caller, Subject},
    log, prompt,
    reply::Reply,
    site::Site,
    vault::{Entry, Kind},
};

const MAX_NAME: usize = 200;

#[derive(Deserialize)]
pub struct SecretRequest {
    #[serde(rename = "type", default)]
    pub kind: Kind,
    pub url: Option<String>,
    pub name: Option<String>,
    pub user: Option<String>,
    pub reason: Option<String>,
    #[serde(default)]
    pub totp: bool,
}

/// A value from a request: `None` when it is missing or blank.
pub fn given(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|value| !value.is_empty())
}

/// What the prompt says about the vault item.
struct Wanted {
    title: &'static str,
    /// The name of the kind for the desktop app: `password`, `card` or `identity`.
    kind: &'static str,
    /// The item as the one-line prompt names it, with its kind in front where the title does
    /// not say it.
    summary: String,
    item: String,
    facts: Vec<&'static str>,
}

fn wanted(kind: Kind, entry: &Entry) -> Wanted {
    let name = prompt::name(entry.name());
    match kind {
        Kind::Login => {
            let user = prompt::name(entry.field("username").unwrap_or("no username"));
            let item = format!("{name} ({user})");
            // The approval lasts for some minutes and also covers the code, so the prompt says so.
            let facts = if entry.has_one_time_code() { vec![prompt::GIVES_CODES] } else { Vec::new() };
            Wanted { title: "Agent wants a password", kind: "password", summary: item.clone(), item, facts }
        }
        Kind::Card => {
            let item = format!(
                "{name} ({} •••• {})",
                prompt::name(entry.field("brand").unwrap_or("card")),
                prompt::last4(entry.field("number").unwrap_or(""))
            );
            Wanted {
                title: "Agent wants a card (one use)",
                kind: "card",
                summary: format!("card {item}"),
                item,
                facts: Vec::new(),
            }
        }
        Kind::Identity => Wanted {
            title: "Agent wants identity info",
            kind: "identity",
            summary: format!("identity {name}"),
            item: name,
            facts: Vec::new(),
        },
    }
}

pub async fn release(app: &Arc<App>, caller: &Caller, request: SecretRequest) -> Result<Reply, Reply> {
    const USAGE: &str = "Send 'url' (the page where the values go, an http or https URL) and 'reason'.";
    let kind = request.kind;
    let name = given(&request.name);
    if name.is_some_and(|name| name.chars().count() > MAX_NAME) {
        return Err(Reply::bad_request("'name' must be at most 200 characters."));
    }
    let reason = prompt::clean(request.reason.as_deref().unwrap_or(""), prompt::MAX_REASON);
    let site = Site::parse(request.url.as_deref().unwrap_or("")).filter(|_| !reason.is_empty());
    let Some(site) = site else {
        return Err(Reply::bad_request(USAGE));
    };

    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    let entry = match kind {
        Kind::Login => app.vault.find_login(&site, given(&request.user)).await?,
        Kind::Card | Kind::Identity => app.vault.find_named(kind, name).await?,
    };
    let item = json!({ "type": kind.as_str(), "host": site.host, "entry": entry.name() });
    let mut requested = item.clone();
    requested["event"] = "request".into();
    requested["reason"] = reason.clone().into();
    log::event(requested);

    let mut wanted = wanted(kind, &entry);
    if !site.is_encrypted() {
        wanted.facts.push(prompt::NOT_ENCRYPTED);
    }
    let ask = Ask {
        title: wanted.title.into(),
        shown: prompt::compose(
            wanted.kind,
            caller.label.as_deref(),
            &site.host,
            &wanted.summary,
            &wanted.item,
            &reason,
            &wanted.facts,
        ),
        single_use: kind == Kind::Card,
        log: caller.tag(item.clone()),
    };
    approvals::request(app, Subject::new(caller, site.target(), entry.id()), ask).await.refusal()?;

    let mut released = entry.released(kind);
    if kind == Kind::Login
        && request.totp
        && entry.has_one_time_code()
        && let Some(code) = app.vault.one_time_code(entry.id()).await
    {
        released["totp"] = code.into();
    }
    // The vault can lock while the request waits for the person.
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    let mut done = item;
    done["event"] = "released".into();
    log::event(done);
    Ok(Reply::ok(released))
}
