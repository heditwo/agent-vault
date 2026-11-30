//! The words for a request, the same in the window, the corner card, the tray menu, the
//! notifications and the history.

use agent_vault_protocol::Parts;

use crate::net::{Link, Snapshot, Vault};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Level {
    Good,
    Warning,
    Bad,
    Quiet,
}

/// If agents can get passwords now, in one or two words.
pub(crate) fn status(snap: &Snapshot) -> (&'static str, Level) {
    match (&snap.link, snap.vault) {
        (Link::Connecting, _) => ("Connecting…", Level::Quiet),
        (Link::NotPaired, _) => ("Not paired", Level::Warning),
        (Link::Offline(_), _) => ("Offline", Level::Bad),
        (Link::Connected, Vault::Unknown) => ("Connected", Level::Good),
        (Link::Connected, Vault::Unlocked) => ("Unlocked", Level::Good),
        (Link::Connected, Vault::Locked) => ("Locked", Level::Warning),
        (Link::Connected, Vault::LoggedOut) => ("Signed out", Level::Warning),
    }
}

/// A request as the app shows it. An empty field is not shown.
#[derive(Debug, PartialEq)]
pub(crate) struct Words {
    /// What the agent wants and for which site, for example `Password for github.com`.
    pub title: String,
    /// The site at the end of `title`. Its end says who owns the site, so a cut removes its
    /// start. Empty for a broker older than `parts`.
    pub host: String,
    /// The vault item, for example `GitHub (hedi)`.
    pub item: String,
    /// Who asks.
    pub caller: String,
    /// The agent's own words. The other fields come from the broker and the vault.
    pub reason: String,
    /// True when the approval is for one use, where the title does not say it.
    pub one_use: bool,
    /// What the approval gives that the other fields do not say, one sentence each. The app
    /// shows each one on a line of its own and never cuts it.
    pub facts: Vec<String>,
}

impl Words {
    /// `title` and `prompt` are what a broker older than `parts` sends: they are then shown as
    /// they are.
    pub(crate) fn of(title: &str, prompt: &str, parts: Option<&Parts>) -> Self {
        let Some(parts) = parts else {
            return Words {
                title: title.to_owned(),
                item: prompt.to_owned(),
                caller: String::new(),
                reason: String::new(),
                one_use: false,
                host: String::new(),
                facts: Vec::new(),
            };
        };
        let host = &parts.host;
        let title = match parts.kind.as_str() {
            "password" => format!("Password for {host}"),
            "card" => format!("Card for {host}"),
            "identity" => format!("Identity for {host}"),
            "change" => format!("Change the password for {host}"),
            "create" => format!("Save a new login for {host}"),
            "totp" => format!("Save a TOTP key for {host}"),
            "totp_replace" => format!("REPLACE the TOTP key for {host}"),
            _ => format!("{title}: {host}"),
        };
        Words {
            title,
            host: host.clone(),
            item: parts.item.clone(),
            caller: parts.caller.clone(),
            reason: parts.reason.clone(),
            one_use: parts.kind == "card",
            facts: parts.facts.clone(),
        }
    }

    /// The title in at most `max` characters. A long site loses its start, never its end.
    pub(crate) fn title_within(&self, max: usize) -> String {
        if self.title.chars().count() <= max {
            return self.title.clone();
        }
        match self.title.strip_suffix(self.host.as_str()).filter(|_| !self.host.is_empty()) {
            Some(action) => {
                let room = max.saturating_sub(action.chars().count() + 1).max(1);
                let skip = self.host.chars().count().saturating_sub(room);
                format!("{action}…{}", self.host.chars().skip(skip).collect::<String>())
            }
            None => cut(&self.title, max),
        }
    }

    /// One line for a menu: the title and the item. The item gives up its room first.
    pub(crate) fn line(&self, max: usize) -> String {
        let title = self.title_within(max);
        let room = max.saturating_sub(title.chars().count() + 2);
        if self.item.is_empty() || room < 4 { title } else { format!("{title}: {}", cut(&self.item, room)) }
    }

    /// The text under the title of a notification. The facts come first, so that the
    /// notification cuts the item or the reason before a fact.
    pub(crate) fn body(&self) -> String {
        self.facts
            .iter()
            .map(String::as_str)
            .chain([self.item.as_str(), self.reason.as_str()])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// `text` in at most `max` characters, with "…" at the end when it is cut.
fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    format!("{}…", text.chars().take(max.saturating_sub(1)).collect::<String>())
}

/// The fingerprint of the paired broker, as `agent-vault device add` shows it.
pub(crate) fn fingerprint(snap: &Snapshot) -> Option<String> {
    snap.broker.as_deref().and_then(agent_vault_protocol::fingerprint_of)
}

pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}
