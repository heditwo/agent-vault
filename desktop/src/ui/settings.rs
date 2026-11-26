//! The Settings page.

use rune::{
    El, col, el, row, spacer, text,
    tok::{Theme, motion, radius, space, type_},
};

use super::widgets::{accent, button};
use crate::{
    install,
    net::{Command, Link, Vault},
    settings::{self, Settings},
    state::{Sends, State},
};

fn switch(key: &'static str, on: bool, dark: bool, t: Theme, f: fn(&mut Settings)) -> El {
    let knob = el()
        .key(format!("{key}-knob"))
        .size(18.0, 18.0)
        .radius(9.0)
        .fill(t.knob)
        .absolute(if on { 18.0 } else { 2.0 }, 2.0);
    el().key(key)
        .role("switch")
        .checked(on)
        .focusable(true)
        .size(38.0, 22.0)
        .radius(11.0)
        .fill(if on { accent(dark) } else { t.control_off })
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            let mut next = s.settings;
            f(&mut next);
            s.settings = next;
            if let Some(shell) = &s.shell {
                shell.apply(next);
            }
        })
        .child(knob)
}

fn setting(key: &'static str, title: &str, detail: &str, on: bool, dark: bool, t: Theme, f: fn(&mut Settings)) -> El {
    row()
        .key(format!("setting-{key}"))
        .w_full()
        .gap(space::S3)
        .center_y()
        .py(space::S2)
        .child(
            col()
                .grow(1.0)
                .gap(2.0)
                .child(text(title.to_owned()).font(type_::BODY).color(t.text))
                .child(text(detail.to_owned()).font(type_::LABEL).color(t.text_secondary).wrap()),
        )
        .child(switch(key, on, dark, t, f).label(title.to_owned()))
}

pub(crate) fn settings_page(s: &State, t: Theme, dark: bool) -> El {
    let v = s.settings;
    let mut rows = col()
        .key("settings")
        .w_full()
        .px(space::S3)
        .py(space::S1)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(setting(
            "on-top",
            "Keep window on top",
            "The Agent Vault window stays above other windows.",
            v.always_on_top,
            dark,
            t,
            |s| s.always_on_top = !s.always_on_top,
        ))
        .child(setting(
            "card",
            "Corner card",
            "Show new requests in a card in the corner of the screen.",
            v.corner_card,
            dark,
            t,
            |s| {
                s.corner_card = !s.corner_card;
                if s.corner_card {
                    s.notifications = false;
                }
            },
        ))
        .child(setting(
            "notifications",
            "Windows notifications",
            "Show new requests as Windows notifications with Approve and Deny, instead of the corner card.",
            v.notifications,
            dark,
            t,
            |s| {
                s.notifications = !s.notifications;
                if s.notifications {
                    s.corner_card = false;
                }
            },
        ))
        .child(setting(
            "auto-update",
            "Install updates automatically",
            "Install new versions from your vault when no request is open. When off, an Install button shows here.",
            v.auto_update,
            dark,
            t,
            |s| s.auto_update = !s.auto_update,
        ))
        .child(setting(
            "hotkey",
            "Global hotkey",
            &format!(
                "{} opens Agent Vault from anywhere. In the window, Enter approves and Esc denies.",
                settings::HOTKEY_LABEL
            ),
            v.hotkey,
            dark,
            t,
            |s| s.hotkey = !s.hotkey,
        ));
    if cfg!(windows) {
        rows = rows.child(setting(
            "autostart",
            "Start with Windows",
            "Start Agent Vault when you sign in.",
            v.start_with_windows,
            dark,
            t,
            |s| s.start_with_windows = !s.start_with_windows,
        ));
    }
    let vault = (s.snap.link == Link::Connected && s.snap.vault == Vault::Unlocked).then(|| {
        row()
            .key("vault")
            .w_full()
            .gap(space::S3)
            .center_y()
            .px(space::S3)
            .py(space::S2)
            .radius(radius::LG)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                col().grow(1.0).gap(2.0).child(text("Vault unlocked").font(type_::BODY).color(t.text)).child(
                    text("Agents get passwords after you approve. Lock it to stop all access.")
                        .font(type_::LABEL)
                        .color(t.text_secondary)
                        .wrap(),
                ),
            )
            .child(button::<State>(
                "lock-vault".into(),
                if s.snap.busy.as_deref() == Some("lock") { "Locking…" } else { "Lock vault" },
                false,
                s.snap.busy.is_none(),
                t,
                dark,
                |s| s.send(Command::LockVault),
            ))
    });
    col()
        .w_full()
        .gap(space::S3)
        .children(vault)
        .child(rows)
        .child(
            row()
                .w_full()
                .gap(space::S3)
                .center_y()
                .child(
                    text(format!("{} {} ({})", install::NAME, env!("CARGO_PKG_VERSION"), install::version()))
                        .key("version")
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                )
                .child(spacer())
                .child(button::<State>(
                    "check-update".into(),
                    if s.snap.update.is_some() { "Install update" } else { "Check for updates" },
                    s.snap.update.is_some(),
                    s.snap.busy.is_none() && s.snap.link == Link::Connected,
                    t,
                    dark,
                    |s| s.send(if s.snap.update.is_some() { Command::InstallUpdate } else { Command::CheckUpdate }),
                )),
        )
        .children(
            s.snap
                .message
                .clone()
                .map(|message| text(message).key("update-message").font(type_::LABEL).color(t.text_secondary).wrap()),
        )
        .children(
            install::PROBLEM
                .get()
                .map(|problem| text(problem.clone()).key("problem").font(type_::LABEL).color(t.text_secondary).wrap()),
        )
}
