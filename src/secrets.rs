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

fn title_and_summary(kind: Kind, entry: &Entry) -> (&'static str, String) {
    let name = prompt::name(entry.name());
    match kind {
        Kind::Login => {
            let user = prompt::name(entry.field("username").unwrap_or("no username"));
            // The approval lasts for some minutes and also covers the code, so the prompt says so.
            let code = if entry.has_one_time_code() { " and its one-time code" } else { "" };
            ("Agent wants a password", format!("{name} ({user}){code}"))
        }
        Kind::Card => (
            "Agent wants a card (one use)",
            format!(
                "card {name} ({} •••• {})",
                prompt::name(entry.field("brand").unwrap_or("card")),
                prompt::last4(entry.field("number").unwrap_or(""))
            ),
        ),
        Kind::Identity => ("Agent wants identity info", format!("identity {name}")),
    }
}

pub async fn release(app: &Arc<App>, caller: &Caller, request: SecretRequest) -> Result<Reply, Reply> {
    const USAGE: &str = "Send 'url' (the page where the values go) and 'reason'.";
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

    let (title, summary) = title_and_summary(kind, &entry);
    let ask = Ask {
        title: title.into(),
        prompt: prompt::compose(caller.label.as_deref(), &site.host, &summary, &reason),
        style: "signal",
        wait: None,
        single_use: kind == Kind::Card,
        log: caller.tag(item.clone()),
    };
    approvals::request(app, Subject::new(caller, site.host.as_str(), entry.id()), ask).await.refusal()?;

    let mut released = entry.released(kind);
    if kind == Kind::Login
        && request.totp
        && entry.has_one_time_code()
        && let Some(code) = app.vault.one_time_code(entry.id()).await
    {
        released["totp"] = code.into();
    }
    let mut done = item;
    done["event"] = "released".into();
    log::event(done);
    Ok(Reply::ok(released))
}
