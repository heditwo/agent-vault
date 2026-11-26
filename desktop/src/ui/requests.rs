//! The Requests page: pairing, the vault's unlock card, and the update banner above the open
//! requests.

use rune::{
    Color, El, Transition, col, el, row, text, text_input,
    tok::{Theme, radius, space, type_},
};

use super::widgets::{accent, button};
use crate::{
    net::{Command, Link, Snapshot, Vault},
    state::{Sends, State},
};

fn warning() -> Color {
    rune::oklch(0.75, 0.15, 75.0)
}

fn error() -> Color {
    rune::oklch(0.65, 0.2, 25.0)
}

/// The connection and, when the broker tells it, the vault: one look shows if agents can get
/// passwords now.
pub(crate) fn status(snap: &Snapshot, t: Theme) -> El {
    let good = rune::oklch(0.7, 0.17, 150.0);
    let (label, color) = match (&snap.link, snap.vault) {
        (Link::Starting, _) => ("Starting", t.text_secondary),
        (Link::NotPaired, _) => ("Not paired", warning()),
        (Link::Connecting, _) => ("Connecting", t.text_secondary),
        (Link::Connected, Vault::Unknown) => ("Connected", good),
        (Link::Connected, Vault::Unlocked) => ("Connected · Vault unlocked", good),
        (Link::Connected, Vault::Locked) => ("Connected · Vault locked", warning()),
        (Link::Connected, Vault::LoggedOut) => ("Connected · No vault account", warning()),
        (Link::Offline(_), _) => ("Offline", error()),
    };
    row()
        .key("status")
        .gap(space::S1)
        .center_y()
        .child(el().size(7.0, 7.0).radius(3.5).fill(color))
        .child(text(label).font(type_::LABEL).color(t.text_secondary))
}

pub(crate) fn setup(s: &State, t: Theme, dark: bool) -> El {
    let busy = s.snap.busy.as_deref() == Some("pair");
    let ready = !busy && s.ticket.text.trim().starts_with("av1.");
    col()
        .key("setup")
        .w_full()
        .gap(space::S3)
        .px(space::S3)
        .py(space::S3)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(text("Pair this PC with your vault").font(type_::TITLE).color(t.text))
        .child(
            text("1. Over SSH, run:  agent-vault device add \"Windows PC\"\n2. Paste the ticket it shows here, then press Pair.")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
        .child(
            el().key("ticket-field")
                .w_full()
                .h(32.0)
                .px(space::S2)
                .radius(radius::MD)
                .fill(t.bg)
                .border(1.0, t.card_border)
                .center_y()
                .child(
                    text_input(&s.ticket, type_::BODY)
                        .key("ticket")
                        .label("Ticket")
                        .single_line()
                        .w_full()
                        .placeholder("av1.…", t.text_secondary)
                        .color(t.text)
                        .on_edit(|s: &mut State| &mut s.ticket)
                        .on_submit(|s: &mut State, _| {
                            if s.ticket.text.trim().starts_with("av1.") && s.snap.busy.is_none() {
                                s.send(Command::Pair(s.ticket.text.trim().to_owned()));
                            }
                        }),
                ),
        )
        .child(button::<State>("pair".into(), if busy { "Pairing…" } else { "Pair" }, true, ready, t, dark, |s| {
            s.send(Command::Pair(s.ticket.text.trim().to_owned()))
        }))
}

/// The master password field and its Unlock button, while the vault is locked.
pub(crate) fn unlock(s: &State, t: Theme, dark: bool) -> El {
    let busy = s.snap.busy.as_deref() == Some("unlock");
    let ready = s.snap.busy.is_none() && !s.password.text.is_empty();
    col()
        .key("unlock")
        .w_full()
        .gap(space::S3)
        .px(space::S3)
        .py(space::S3)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(text("The vault is locked").font(type_::TITLE).color(t.text))
        .child(
            text("Agents cannot get passwords until you unlock it.").font(type_::BODY).color(t.text_secondary).wrap(),
        )
        .child(
            el().key("password-field")
                .w_full()
                .h(32.0)
                .px(space::S2)
                .radius(radius::MD)
                .fill(t.bg)
                .border(1.0, t.card_border)
                .center_y()
                .child(
                    text_input(&s.password, type_::BODY)
                        .key("password")
                        .label("Master password")
                        .single_line()
                        .secure()
                        .w_full()
                        .placeholder("Bitwarden master password", t.text_secondary)
                        .color(t.text)
                        .on_edit(|s: &mut State| &mut s.password)
                        .on_submit(|s: &mut State, _| s.unlock()),
                ),
        )
        .children(
            s.snap
                .unlock_error
                .clone()
                .map(|message| text(message).key("unlock-error").font(type_::LABEL).color(error()).wrap()),
        )
        .child(button::<State>(
            "unlock".into(),
            if busy { "Unlocking…" } else { "Unlock" },
            true,
            ready,
            t,
            dark,
            |s| s.unlock(),
        ))
}

/// The broker has no Bitwarden account, so there is nothing to unlock from here.
pub(crate) fn logged_out(t: Theme) -> El {
    col()
        .key("logged-out")
        .w_full()
        .gap(space::S3)
        .px(space::S3)
        .py(space::S3)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(text("No Bitwarden account").font(type_::TITLE).color(t.text))
        .child(
            text("Agents cannot get passwords until you log in.\nOver SSH, on the vault machine, run:  agent-vault login")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
}

pub(crate) fn update_banner(version: &str, busy: bool, auto: bool, t: Theme, dark: bool) -> El {
    let detail = if busy {
        format!("Installing version {version}. Agent Vault restarts in a moment.")
    } else if auto {
        format!("Version {version} is ready. It installs when no request is open.")
    } else {
        format!("Version {version} is ready on your vault.")
    };
    row()
        .key("update-banner")
        .w_full()
        .gap(space::S3)
        .center_y()
        .px(space::S3)
        .py(space::S2)
        .radius(radius::LG)
        .fill(accent(dark).alpha(0.14))
        .border(1.0, accent(dark).alpha(0.4))
        .transition(Transition::offset(0.0, -6.0).combined(Transition::opacity()))
        .child(
            col()
                .grow(1.0)
                .gap(2.0)
                .child(text("Update available").font(type_::TITLE).color(t.text))
                .child(text(detail).font(type_::LABEL).color(t.text_secondary).wrap()),
        )
        .child(button::<State>(
            "install-update".into(),
            if busy { "Installing…" } else { "Install" },
            true,
            !busy,
            t,
            dark,
            |s| s.send(Command::InstallUpdate),
        ))
}
