//! What the window and the corner card show.

use std::sync::Arc;

use agent_vault_protocol::{Item, Password};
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
    pub(crate) settings: Settings,
    pub(crate) shell: Option<Arc<Shell>>,
}

impl Default for State {
    fn default() -> Self {
        State {
            snap: Snapshot::default(),
            ticket: TextEdit::default(),
            password: TextEdit::default().secure(),
            page: Page::default(),
            settings: Settings::default(),
            shell: None,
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
}

#[derive(Default)]
pub(crate) struct Card {
    pub(crate) snap: Snapshot,
    pub(crate) shell: Option<Arc<Shell>>,
}

pub(crate) trait Sends {
    fn shell(&self) -> Option<&Arc<Shell>>;
    fn send(&self, command: Command) {
        if let Some(shell) = self.shell() {
            shell.send(command);
        }
    }
}

impl Sends for State {
    fn shell(&self) -> Option<&Arc<Shell>> {
        self.shell.as_ref()
    }
}

impl Sends for Card {
    fn shell(&self) -> Option<&Arc<Shell>> {
        self.shell.as_ref()
    }
}

/// Two open requests, for the headless scenes.
pub(crate) fn sample(s: &mut State) {
    s.snap.link = Link::Connected;
    s.snap.items = vec![
        Item {
            id: "a1".into(),
            title: "Agent wants a password".into(),
            prompt: "[diamondcatz …4f2a] github.com: GitHub (hedi). Reason: Sign in to check Actions".into(),
            expires_in: 170,
        },
        Item {
            id: "b2".into(),
            title: "Agent wants a card (one use)".into(),
            prompt: "[shop …9c1d] shop.example: card Visa (Visa •••• 4242). Reason: Pay for order 1234".into(),
            expires_in: 140,
        },
    ];
}

/// Connected to a broker with a locked vault, for the headless scenes.
pub(crate) fn locked(s: &mut State) {
    s.snap.link = Link::Connected;
    s.snap.vault = Vault::Locked;
}
