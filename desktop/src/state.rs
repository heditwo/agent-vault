//! What the window and the corner card show.

use std::sync::Arc;

use agent_vault_protocol::Item;
use rune::TextEdit;

use crate::{
    net::{Command, Link, Snapshot},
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

#[derive(Default)]
pub(crate) struct State {
    pub(crate) snap: Snapshot,
    pub(crate) ticket: TextEdit,
    pub(crate) page: Page,
    pub(crate) settings: Settings,
    pub(crate) shell: Option<Arc<Shell>>,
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
