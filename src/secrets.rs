//! Reading from the vault after the person approves: the broker fills a login, a card or an
//! identity into the agent's browser tab itself (see `fill`). No value goes to the agent.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;

use rbw::api::UriMatchType;

use crate::{
    app::{self, App},
    approvals::{self, Ask, Caller, Subject},
    browse,
    fill::{self, FieldKind, Rule, Target, Values, Website},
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

/// A request that passed its checks, with the item that it is for.
struct Found {
    entry: Entry,
    site: Site,
    reason: String,
    /// For the log: the type, the host and the item.
    item: serde_json::Value,
}

fn usage_error(request: &SecretRequest) -> Result<(Site, String), Reply> {
    const USAGE: &str = "Send 'url' (the page where the values go, an http or https URL) and 'reason'.";
    if given(&request.name).is_some_and(|name| name.chars().count() > MAX_NAME) {
        return Err(Reply::bad_request("'name' must be at most 200 characters."));
    }
    let reason = prompt::clean(request.reason.as_deref().unwrap_or(""), prompt::MAX_REASON);
    let site = Site::parse(request.url.as_deref().unwrap_or("")).filter(|_| !reason.is_empty());
    site.map(|site| (site, reason)).ok_or_else(|| Reply::bad_request(USAGE))
}

async fn find(app: &Arc<App>, request: &SecretRequest) -> Result<Found, Reply> {
    let kind = request.kind;
    let (site, reason) = usage_error(request)?;
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    let entry = match kind {
        Kind::Login => app.vault.find_login(&site, given(&request.user)).await?,
        Kind::Card | Kind::Identity => app.vault.find_named(kind, given(&request.name)).await?,
    };
    let item = json!({ "type": kind.as_str(), "host": site.host, "entry": entry.name() });
    let mut requested = item.clone();
    requested["event"] = "request".into();
    requested["reason"] = reason.clone().into();
    log::event(requested);
    Ok(Found { entry, site, reason, item })
}

/// Asks the person, or uses a grant that covers the request.
/// `frames` are the card or identity frames that are not the top page. The approval is for them
/// only.
async fn approve(app: &Arc<App>, caller: &Caller, kind: Kind, found: &Found, frames: &[String]) -> Result<(), Reply> {
    let Found { entry, site, reason, item } = found;
    let mut wanted = wanted(kind, entry);
    if !site.is_encrypted() {
        wanted.facts.push(prompt::NOT_ENCRYPTED);
    }
    let frames_line = prompt::frames(kind, frames);
    let mut facts: Vec<&str> = wanted.facts.clone();
    facts.extend(frames_line.as_deref());
    let ask = Ask {
        title: wanted.title.into(),
        shown: prompt::compose(
            wanted.kind,
            caller.label.as_deref(),
            &site.host,
            &wanted.summary,
            &wanted.item,
            reason,
            &facts,
        ),
        single_use: kind == Kind::Card,
        log: caller.tag(item.clone()),
    };
    let subject = match frames {
        [] => entry.id().to_owned(),
        _ => json!([entry.id(), frames]).to_string(),
    };
    approvals::request(app, Subject::new(caller, site.target(), subject), ask).await.refusal()?;
    // The vault can lock while the request waits for the person.
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    Ok(())
}

const LOGIN_FIELDS: [FieldKind; 3] = [FieldKind::Username, FieldKind::Password, FieldKind::Totp];
const IDENTITY_FIELDS: [FieldKind; 15] = [
    FieldKind::Title,
    FieldKind::FirstName,
    FieldKind::MiddleName,
    FieldKind::LastName,
    FieldKind::FullName,
    FieldKind::Email,
    FieldKind::Phone,
    FieldKind::Address1,
    FieldKind::Address2,
    FieldKind::Address3,
    FieldKind::City,
    FieldKind::State,
    FieldKind::PostalCode,
    FieldKind::Country,
    FieldKind::Username,
];
const CARD_FIELDS: [FieldKind; 6] = [
    FieldKind::CardholderName,
    FieldKind::Number,
    FieldKind::ExpMonth,
    FieldKind::ExpYear,
    FieldKind::Exp,
    FieldKind::Code,
];

/// A card's values as forms want them: the month with two digits, and MM/YY for one field.
fn card_values(entry: &Entry) -> Values {
    let month = entry.field("exp_month").map(|month| format!("{:0>2}", month.trim()));
    let year = entry.field("exp_year").map(str::trim);
    let short_year = year.map(|year| {
        let digits: Vec<char> = year.chars().collect();
        digits[digits.len().saturating_sub(2)..].iter().collect::<String>()
    });
    let exp = month.as_deref().zip(short_year).map(|(month, year)| format!("{month}/{year}"));
    Values::new()
        .with(FieldKind::CardholderName, entry.field("cardholder_name"))
        .with(FieldKind::Number, entry.field("number"))
        .with(FieldKind::ExpMonth, month.as_deref())
        .with(FieldKind::ExpYear, year)
        .with(FieldKind::Exp, exp.as_deref())
        .with(FieldKind::Code, entry.field("code"))
}

/// An identity's values. The SSN, passport and license numbers are never here.
fn identity_values(entry: &Entry) -> Values {
    let names = ["first_name", "middle_name", "last_name"];
    let full_name: Vec<&str> = names.iter().filter_map(|name| entry.field(name)).map(str::trim).collect();
    let full_name = full_name.join(" ");
    let field = |name: &str| entry.field(name);
    Values::identity()
        .with(FieldKind::Title, field("title"))
        .with(FieldKind::FirstName, field("first_name"))
        .with(FieldKind::MiddleName, field("middle_name"))
        .with(FieldKind::LastName, field("last_name"))
        .with(FieldKind::FullName, Some(full_name.as_str()).filter(|name| !name.is_empty()))
        .with(FieldKind::Email, field("email"))
        .with(FieldKind::Phone, field("phone"))
        .with(FieldKind::Address1, field("address1"))
        .with(FieldKind::Address2, field("address2"))
        .with(FieldKind::Address3, field("address3"))
        .with(FieldKind::City, field("city"))
        .with(FieldKind::State, field("state"))
        .with(FieldKind::PostalCode, field("postal_code"))
        .with(FieldKind::Country, field("country"))
        .with(FieldKind::Username, field("username"))
}

/// The login rule of a fill: the site of the request, and the websites of the item.
fn login_rule(site: &Site, websites: &[Website]) -> Rule {
    Rule::Login {
        site: Website { uri: site.origin.clone(), match_type: Some(UriMatchType::Host) },
        websites: websites.to_vec(),
    }
}

/// Fills a login, a card or an identity into the agent's browser tab, after the person approves. The agent
/// gets only fixed codes.
pub async fn fill(app: &Arc<App>, caller: &Caller, request: SecretRequest, target: Target) -> Result<Reply, Reply> {
    let kind = request.kind;
    let allowed: &[FieldKind] = match kind {
        Kind::Login => &LOGIN_FIELDS,
        Kind::Card => &CARD_FIELDS,
        Kind::Identity => &IDENTITY_FIELDS,
    };
    target.validate(allowed)?;
    let place = app::fill_place(&app.fills)?;
    let found = find(app, &request).await?;
    let rule = match kind {
        Kind::Login => login_rule(&found.site, &app.vault.login_websites(found.entry.id()).await),
        Kind::Card => Rule::card(Website { uri: found.site.target(), match_type: Some(UriMatchType::Host) }),
        Kind::Identity => Rule::identity(Website { uri: found.site.target(), match_type: Some(UriMatchType::Host) }),
    };
    let entry = &found.entry;
    let values = |code: Option<&str>| match kind {
        Kind::Login => Values::new()
            .with(FieldKind::Username, entry.username())
            .with(FieldKind::Password, entry.password())
            .with(FieldKind::Totp, code),
        Kind::Card => card_values(entry),
        Kind::Identity => identity_values(entry),
    };
    // The code changes each 30 seconds, so the check before the prompt uses a stand-in of its
    // usual length.
    let stand_in = entry.has_one_time_code().then_some("000000");
    let program = browse::program(app.config.browse.as_deref());
    let frames = fill::precheck(program.as_deref(), &target, &rule, Some(&values(stand_in)))
        .await
        .map_err(|failure| failure.reply())?;
    let frames = if kind == Kind::Login { Vec::new() } else { frames };
    drop(place);
    approve(app, caller, kind, &found, &frames).await?;
    let rule = rule.approved(&frames);

    let code = match target.refs.contains_key(&FieldKind::Totp) {
        true => app.vault.one_time_code(entry.id()).await,
        false => None,
    };
    let values = values(code.as_deref());
    // The vault can lock while this call waits for a free place.
    let _place = app::wait_fill_place(&app.fills).await;
    if !app.vault.is_unlocked().await {
        return Err(Reply::vault_locked());
    }
    let outcome = fill::run(program.as_deref(), &target, &rule, &values).await;
    let mut line = caller.tag(found.item.clone());
    match &outcome {
        Ok(filled) => {
            line["event"] = "filled".into();
            line["fields"] = filled.body()["filled"].clone();
        }
        Err(failure) => {
            line["event"] = "fill_failed".into();
            line["error"] = failure.code.as_str().into();
            line["step"] = failure.body()["step"].clone();
        }
    }
    log::event(line);
    let mut extra = json!({ "name": entry.name() });
    if kind == Kind::Login {
        extra["username"] = entry.username().into();
    }
    let reply = fill::reply(&outcome, &values, extra);
    if reply.status.is_success() { Ok(reply) } else { Err(reply) }
}
