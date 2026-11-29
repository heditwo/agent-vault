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
    /// The vault item, for example `GitHub (hedi)`.
    pub item: String,
    /// Who asks.
    pub caller: String,
    /// The agent's own words. The other fields come from the broker and the vault.
    pub reason: String,
    /// True when the approval is for one use, where the title does not say it.
    pub one_use: bool,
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
            _ => format!("{title}: {host}"),
        };
        Words {
            title,
            item: parts.item.clone(),
            caller: parts.caller.clone(),
            reason: parts.reason.clone(),
            one_use: parts.kind == "card",
        }
    }

    /// One line for a menu: the title and the item.
    pub(crate) fn line(&self, max: usize) -> String {
        let line = if self.item.is_empty() { self.title.clone() } else { format!("{}: {}", self.title, self.item) };
        if line.chars().count() > max { format!("{}…", line.chars().take(max - 1).collect::<String>()) } else { line }
    }

    /// The text under the title of a notification.
    pub(crate) fn body(&self) -> String {
        [self.item.as_str(), self.reason.as_str()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(kind: &str) -> Parts {
        Parts {
            kind: kind.into(),
            caller: "diamondcatz …4f2a".into(),
            host: "github.com".into(),
            item: "GitHub (hedi)".into(),
            reason: "Sign in to check Actions".into(),
        }
    }

    #[test]
    fn each_kind_of_request_names_what_the_agent_gets() {
        let title = |kind: &str| Words::of("Agent wants a password", "one line", Some(&parts(kind))).title;

        assert_eq!(title("password"), "Password for github.com");
        assert_eq!(title("card"), "Card for github.com");
        assert_eq!(title("identity"), "Identity for github.com");
        assert_eq!(title("change"), "Change the password for github.com");
        assert_eq!(title("create"), "Save a new login for github.com");
        assert_eq!(title("totp"), "Save a TOTP key for github.com");
        assert_eq!(title("a kind from a newer broker"), "Agent wants a password: github.com");
    }

    #[test]
    fn a_request_from_an_older_broker_shows_as_the_broker_wrote_it() {
        let words = Words::of("Agent wants a password", "github.com: GitHub (hedi). Reason: Sign in", None);

        assert_eq!(words.title, "Agent wants a password");
        assert_eq!(words.item, "github.com: GitHub (hedi). Reason: Sign in");
        assert_eq!(words.body(), "github.com: GitHub (hedi). Reason: Sign in");
        assert!(words.caller.is_empty() && words.reason.is_empty());
    }

    #[test]
    fn a_menu_line_is_cut_and_a_notification_has_the_item_and_the_reason() {
        let words = Words::of("", "", Some(&parts("password")));

        assert_eq!(words.line(60), "Password for github.com: GitHub (hedi)");
        assert_eq!(words.line(20), "Password for github…");
        assert_eq!(words.body(), "GitHub (hedi)\nSign in to check Actions");
        assert!(Words::of("", "", Some(&parts("card"))).one_use);
        assert_eq!(
            (count(1, "request", "requests"), count(3, "request", "requests")),
            ("1 request".into(), "3 requests".into())
        );
    }
}
