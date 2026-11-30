//! The Requests page: pairing, the vault's cards, the update banner and the open requests.

use rune::{
    El, Transition, col, el, row, text, text_input,
    tok::{radius, space, type_},
};

use super::{
    settings::{FORGET_EFFECT, forget_control},
    widgets::{Press, Tone, Ui, button, panel},
};
use crate::{
    net::{Busy, Command, Link, Snapshot},
    state::{Sends, State},
    wording::{self, Level},
};

/// A dot and one or two words: if agents can get passwords now.
pub(crate) fn status(snap: &Snapshot, ui: Ui) -> El {
    let (label, level) = wording::status(snap);
    let color = match level {
        Level::Good => ui.good(),
        Level::Warning => ui.warning(),
        Level::Bad => ui.danger(),
        Level::Quiet => ui.t.text_secondary.alpha(0.5),
    };
    row()
        .key("status")
        .role("status")
        .label(label)
        .gap(6.0)
        .center_y()
        .child(el().size(7.0, 7.0).radius(3.5).fill(color))
        .child(text(label).font(type_::LABEL).color(ui.t.text_secondary))
}

fn field(key: &'static str, input: El, ui: Ui) -> El {
    el().key(key)
        .role("textbox")
        .w_full()
        .h(32.0)
        .px(space::S2)
        .radius(radius::MD)
        .fill(ui.t.bg)
        .border(1.0, ui.t.card_border)
        .focus_within_ring(1.5, -1.0, ui.accent())
        .center_y()
        .child(input)
}

fn heading(title: &str, ui: Ui) -> El {
    text(title.to_owned()).font(type_::TITLE).color(ui.t.text)
}

fn problem(key: &'static str, message: Option<&String>, ui: Ui) -> Option<El> {
    message.map(|message| text(message.clone()).key(key).font(type_::LABEL).color(ui.danger()).wrap())
}

/// A command for the vault machine, in the fixed-width font and in a frame of its own.
fn command(line: &str, ui: Ui) -> El {
    row()
        .w_full()
        .px(space::S2)
        .py(6.0)
        .radius(radius::SM)
        .fill(ui.well())
        .child(text(line.to_owned()).font(type_::MONO_CAPTION.mono()).color(ui.t.text).selectable(true))
}

/// The fingerprint of the broker in the ticket, to compare with the one on the vault machine.
fn ticket_fingerprint(fingerprint: &str, s: &State, ui: Ui) -> El {
    let idle = s.snap.busy.is_none();
    col()
        .key("ticket-fingerprint")
        .w_full()
        .gap(space::S2)
        .child(text("Vault fingerprint").font(type_::LABEL).color(ui.t.text_secondary))
        .child(
            row().w_full().px(space::S2).py(6.0).radius(radius::SM).fill(ui.well()).child(
                text(fingerprint.to_owned())
                    .key("ticket-fingerprint-value")
                    .font(type_::TITLE.mono())
                    .color(ui.t.text)
                    .selectable(true),
            ),
        )
        .child(text(PAIR_CHECK).font(type_::BODY).color(ui.t.text).wrap())
        .child(
            row()
                .w_full()
                .gap(space::S2)
                .child(
                    button::<State>("pair-cancel", "Cancel", None, Tone::Plain, Press::when(idle), ui, |s, _| {
                        s.ticket_check = None
                    })
                    .grow(1.0),
                )
                .child(
                    button::<State>("pair", "Pair", None, Tone::Primary, Press::when(idle), ui, |s, _| s.pair())
                        .grow(1.0),
                ),
        )
}

const PAIR_CHECK: &str = "Compare it with the fingerprint that 'agent-vault device add' shows on the vault machine. \
    Pair only if they are the same.";

pub(crate) fn setup(s: &State, ui: Ui) -> El {
    let busy = s.snap.busy == Some(Busy::Pair);
    let ready = s.snap.busy.is_none() && !s.ticket.text.trim().is_empty();
    let (fingerprint, ticket_error) = match s.checked_ticket() {
        Some(Ok(fingerprint)) => (Some(fingerprint.as_str()), None),
        Some(Err(error)) => (None, Some(error)),
        None => (None, None),
    };
    let next = if busy || fingerprint.is_some() {
        None
    } else {
        Some(
            row().w_full().child(
                button::<State>("check-ticket", "Continue", None, Tone::Primary, Press::when(ready), ui, |s, _| {
                    s.check_ticket()
                })
                .grow(1.0),
            ),
        )
    };
    let pairing = busy.then(|| {
        row()
            .w_full()
            .child(button::<State>("pair", "Pairing…", None, Tone::Primary, Press::Busy, ui, |_, _| {}).grow(1.0))
    });
    panel("setup", ui)
        .child(
            col().w_full().gap(2.0).child(heading("Pair with your vault", ui)).child(
                text("Run this command on the vault machine, then paste the ticket that it prints.")
                    .font(type_::BODY)
                    .color(ui.t.text_secondary)
                    .wrap(),
            ),
        )
        .child(command("agent-vault device add", ui))
        .child(field(
            "ticket-field",
            text_input(&s.ticket, type_::BODY)
                .key("ticket")
                .label("Ticket")
                .single_line()
                .w_full()
                .placeholder("Ticket", ui.t.text_secondary)
                .color(ui.t.text)
                .on_edit(|s: &mut State| &mut s.ticket)
                .on_submit(|s: &mut State, _| s.check_ticket()),
            ui,
        ))
        .children(problem("ticket-error", ticket_error, ui))
        .children(problem("pair-error", s.snap.pair_error.as_ref().filter(|_| ticket_error.is_none()), ui))
        .children(fingerprint.filter(|_| !busy).map(|fingerprint| ticket_fingerprint(fingerprint, s, ui)))
        .children(next)
        .children(pairing)
}

pub(crate) fn unlock(s: &State, ui: Ui) -> El {
    let busy = s.snap.busy == Some(Busy::Unlock);
    let ready = s.snap.busy.is_none() && !s.password.text.is_empty();
    // The master password goes to the paired broker: its fingerprint says which one.
    let fingerprint = wording::fingerprint(&s.snap).map(|fingerprint| {
        text(format!("Vault fingerprint: {fingerprint}"))
            .key("unlock-fingerprint")
            .font(type_::LABEL)
            .color(ui.t.text_secondary)
            .selectable(true)
    });
    panel("unlock", ui)
        .child(col().w_full().gap(2.0).child(heading("Vault locked", ui)).children(fingerprint))
        .child(field(
            "password-field",
            text_input(&s.password, type_::BODY)
                .key("password")
                .label("Master password")
                .single_line()
                .secure()
                .w_full()
                .placeholder("Master password", ui.t.text_secondary)
                .color(ui.t.text)
                .on_edit(|s: &mut State| &mut s.password)
                .on_submit(|s: &mut State, _| s.unlock()),
            ui,
        ))
        .children(problem("unlock-error", s.snap.unlock_error.as_ref(), ui))
        .child(
            row().w_full().child(
                button::<State>(
                    "unlock",
                    if busy { "Unlocking…" } else { "Unlock" },
                    None,
                    Tone::Primary,
                    Press::of(ready, busy),
                    ui,
                    |s, _| s.unlock(),
                )
                .grow(1.0),
            ),
        )
}

/// The broker has no Bitwarden account, so there is nothing to unlock from here.
pub(crate) fn logged_out(ui: Ui) -> El {
    panel("logged-out", ui)
        .child(
            col()
                .w_full()
                .gap(2.0)
                .child(heading("Not signed in to Bitwarden", ui))
                .child(text("On the vault machine, run:").font(type_::BODY).color(ui.t.text_secondary)),
        )
        .child(command("agent-vault login", ui))
}

/// The vault machine does not answer. The app tries again by itself, and the person can
/// remove the pairing: a vault that no longer exists never answers.
pub(crate) fn offline(reason: &str, s: &State, ui: Ui) -> El {
    let asks = s.confirm_forget || s.snap.busy == Some(Busy::Unpair);
    let (title, body) = if asks {
        ("Forget this vault?", FORGET_EFFECT)
    } else {
        ("Cannot reach the vault", "Trying again every 10 seconds.")
    };
    let mut card = panel("offline", ui).child(
        col()
            .w_full()
            .gap(2.0)
            .child(heading(title, ui))
            .child(text(body).font(type_::BODY).color(ui.t.text_secondary).wrap()),
    );
    if !asks {
        card = card.child(
            text(reason.to_owned())
                .key("offline-reason")
                .font(type_::LABEL)
                .color(ui.t.text_secondary)
                .wrap()
                .max_lines(3)
                .selectable(true),
        );
    }
    card.child(row().w_full().justify_end().child(forget_control(s, ui)))
}

pub(crate) fn update_banner(version: &str, s: &State, ui: Ui) -> El {
    let busy = s.snap.busy == Some(Busy::Update);
    let waits = s.settings.auto_update && !s.snap.items.is_empty();
    let title = if busy { format!("Installing {version}…") } else { format!("Update {version} is ready") };
    let mut banner =
        row()
            .key("update-banner")
            .w_full()
            .gap(space::S3)
            .center_y()
            .px(space::S3)
            .py(space::S2)
            .radius(radius::LG)
            .fill(ui.accent().alpha(0.12))
            .border(1.0, ui.accent().alpha(0.35))
            .transition(Transition::offset(0.0, -6.0).combined(Transition::opacity()))
            .child(col().grow(1.0).gap(2.0).child(text(title).font(type_::TITLE).color(ui.t.text)).children(
                (waits && !busy).then(|| {
                    text("It installs after the open requests.").font(type_::LABEL).color(ui.t.text_secondary)
                }),
            ));
    if !busy {
        banner = banner.child(button::<State>(
            "install-update",
            "Install now",
            None,
            Tone::Primary,
            Press::when(s.snap.busy.is_none() && s.snap.link == Link::Connected),
            ui,
            |s, _| s.send(Command::InstallUpdate),
        ));
    }
    banner
}
