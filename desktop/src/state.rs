//! What the window and the corner card show.

use std::{collections::HashSet, sync::Arc};

use agent_vault_protocol::{Item, Parts, Password, Ticket, fingerprint};
use rune::TextEdit;

use crate::{
    net::{Command, Link, Snapshot, Vault},
    settings::Settings,
    shell::Shell,
};

#[derive(Clone, Copy, Default, PartialEq)]
pub(crate) enum Page {
    #[default]
    Requests,
    History,
    Settings,
}

pub(crate) struct State {
    pub(crate) snap: Snapshot,
    pub(crate) ticket: TextEdit,
    /// The master password while the person types it. It is not in `snap`, which goes to the
    /// overlay and is compared on each change.
    pub(crate) password: TextEdit,
    pub(crate) page: Page,
    /// The person pressed "Forget this vault", and the app asks if they are sure.
    pub(crate) confirm_forget: bool,
    pub(crate) settings: Settings,
    pub(crate) shell: Option<Arc<Shell>>,
    /// For the headless scenes: the window shows the corner card, which is a window of its own.
    pub(crate) card_preview: bool,
    /// The open requests that can be approved now (see `Shell::publish`).
    pub(crate) ready: HashSet<String>,
    /// The ticket that the person asked to pair with, and the broker fingerprint in it or why it
    /// is not valid. The app pairs only after the person compares the fingerprint.
    pub(crate) ticket_check: Option<(String, Result<String, String>)>,
}

impl Default for State {
    fn default() -> Self {
        State {
            snap: Snapshot::default(),
            ticket: TextEdit::default(),
            password: TextEdit::default().secure(),
            page: Page::default(),
            confirm_forget: false,
            settings: Settings::default(),
            shell: None,
            card_preview: false,
            ready: HashSet::new(),
            ticket_check: None,
        }
    }
}

impl State {
    /// Sends the typed password and clears the field. The text moves into the command without a
    /// copy, and `Password` sets its bytes to zero when the request is sent.
    pub(crate) fn unlock(&mut self) {
        if self.password.text.is_empty() || self.snap.busy.is_some() {
            return;
        }
        let password = Password::new(std::mem::take(&mut self.password.text));
        self.password.clear();
        self.send(Command::UnlockVault(password));
    }

    /// Reads the ticket and shows the broker fingerprint in it, or why the ticket is not valid.
    pub(crate) fn check_ticket(&mut self) {
        let ticket = self.ticket.text.trim();
        if ticket.is_empty() || self.snap.busy.is_some() {
            return;
        }
        let result = ticket.parse::<Ticket>().map(|parsed| fingerprint(&parsed.broker));
        self.ticket_check = Some((ticket.to_owned(), result));
    }

    /// The fingerprint of the ticket in the field, after `check_ticket`, or why it is not valid.
    pub(crate) fn checked_ticket(&self) -> Option<&Result<String, String>> {
        self.ticket_check.as_ref().filter(|(ticket, _)| ticket == self.ticket.text.trim()).map(|(_, result)| result)
    }

    /// Pairs after the person compared the fingerprint.
    pub(crate) fn pair(&mut self) {
        if self.snap.busy.is_some() || !matches!(self.checked_ticket(), Some(Ok(_))) {
            return;
        }
        if let Some((ticket, _)) = &self.ticket_check {
            self.send(Command::Pair(ticket.clone()));
        }
    }

    pub(crate) fn go(&mut self, page: Page) {
        self.page = page;
        self.confirm_forget = false;
        if page == Page::History {
            self.send(Command::LoadHistory);
        }
    }
}

#[derive(Default)]
pub(crate) struct Card {
    pub(crate) snap: Snapshot,
    pub(crate) shell: Option<Arc<Shell>>,
    pub(crate) ready: HashSet<String>,
}

pub(crate) trait Sends {
    fn shell(&self) -> Option<&Arc<Shell>>;
    fn ready(&self) -> &HashSet<String>;
    fn send(&self, command: Command) {
        if let Some(shell) = self.shell() {
            shell.send(command);
        }
    }
    /// Approves only a request that kept its place for a moment: the shell checks it again.
    fn approve(&self, id: &str) {
        if self.ready().contains(id) {
            self.send(Command::Approve(id.to_owned()));
        }
    }
}

impl Sends for State {
    fn shell(&self) -> Option<&Arc<Shell>> {
        self.shell.as_ref()
    }
    fn ready(&self) -> &HashSet<String> {
        &self.ready
    }
}

impl Sends for Card {
    fn shell(&self) -> Option<&Arc<Shell>> {
        self.shell.as_ref()
    }
    fn ready(&self) -> &HashSet<String> {
        &self.ready
    }
}

pub(crate) fn parts(kind: &str, caller: &str, host: &str, item: &str, reason: &str) -> Option<Parts> {
    Some(Parts {
        kind: kind.into(),
        caller: caller.into(),
        host: host.into(),
        item: item.into(),
        reason: reason.into(),
        facts: Vec::new(),
    })
}

/// A broker key for the headless scenes: the public key of the first test in RFC 8032.
pub(crate) const SAMPLE_BROKER: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/// Two open requests, for the headless scenes.
pub(crate) fn sample(s: &mut State) {
    s.snap.link = Link::Connected;
    s.snap.broker = Some(SAMPLE_BROKER.into());
    s.snap.vault = Vault::Unlocked;
    s.snap.items = vec![
        Item {
            id: "a1".into(),
            title: "Agent wants a password".into(),
            prompt: "[diamondcatz …4f2a] github.com: GitHub (hedi). Reason: Sign in to check Actions".into(),
            expires_in: 170,
            parts: parts("password", "diamondcatz …4f2a", "github.com", "GitHub (hedi)", "Sign in to check Actions"),
        },
        Item {
            id: "b2".into(),
            title: "Agent wants a card (one use)".into(),
            prompt: "[shop …9c1d] shop.example: card Visa (Visa •••• 4242). Reason: Pay for order 1234".into(),
            expires_in: 140,
            parts: parts("card", "shop …9c1d", "shop.example", "Visa (Visa •••• 4242)", "Pay for order 1234"),
        },
    ];
    settle(s);
}

/// The scenes show requests that are on screen for some time, so they can be approved.
pub(crate) fn settle(s: &mut State) {
    s.ready = s.snap.items.iter().map(|item| item.id.clone()).collect();
}

/// Finished requests, for the headless scenes. The last one is from a broker older than
/// `parts`.
pub(crate) fn sample_history(s: &mut State) {
    use agent_vault_protocol::HistoryEntry;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let entry = |ago: u64, title: &str, status: &str, by: &str, parts: Option<Parts>| HistoryEntry {
        time: now - ago,
        title: title.into(),
        prompt: "www.uniqlo.com: identity Me. Reason: Fill the shipping address".into(),
        status: status.into(),
        by: by.into(),
        parts,
    };
    s.snap.link = Link::Connected;
    s.snap.vault = Vault::Unlocked;
    s.page = Page::History;
    s.snap.history = Some(vec![
        entry(
            40,
            "Agent wants a password",
            "approved",
            "Windows PC",
            parts("password", "diamondcatz …4f2a", "github.com", "GitHub (hedi)", "Sign in to check Actions")
                .map(|parts| Parts { facts: vec!["Also gives the one-time codes.".into()], ..parts }),
        ),
        entry(
            300,
            "Agent wants a card (one use)",
            "denied",
            "phone",
            parts("card", "shop …9c1d", "shop.example", "Visa (Visa •••• 4242)", "Pay for order 1234"),
        ),
        entry(
            3900,
            "Agent wants to CHANGE a password",
            "approved",
            "earlier approval",
            parts("change", "diamondcatz …4f2a", "github.com", "GitHub (hedi)", "Rotate the password after the leak"),
        ),
        entry(
            9000,
            "Agent wants to SAVE a new login",
            "expired",
            "",
            parts("create", "", "accounts.example.org", "Example (hedi@example.org)", "Sign up for the newsletter"),
        ),
        entry(90000, "Agent wants identity info", "undelivered", "", None),
    ]);
}

/// Connected to a broker with a locked vault, for the headless scenes.
pub(crate) fn locked(s: &mut State) {
    s.snap.link = Link::Connected;
    s.snap.broker = Some(SAMPLE_BROKER.into());
    s.snap.vault = Vault::Locked;
}
