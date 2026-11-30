//! The Settings page.

use rune::{
    El, col, el, row, text,
    tok::{motion, radius, space, type_},
};

use super::widgets::{Press, Tone, Ui, button, separator};
use crate::{
    install,
    net::{Busy, Command, Link, Vault},
    settings::{self, Settings},
    state::{Page, Sends, State},
    wording,
};

/// Changes the settings and applies them: the window, the hotkey, the corner card.
fn change(s: &mut State, f: impl Fn(&mut Settings)) {
    let mut next = s.settings;
    f(&mut next);
    s.settings = next;
    if let Some(shell) = &s.shell {
        shell.apply(next);
    }
}

fn switch(key: &'static str, label: &str, on: bool, ui: Ui, f: fn(&mut Settings)) -> El {
    let knob = el()
        .key(format!("{key}-knob"))
        .size(18.0, 18.0)
        .radius(9.0)
        .fill(ui.t.knob)
        .absolute(if on { 18.0 } else { 2.0 }, 2.0);
    el().key(key)
        .role("switch")
        .label(label.to_owned())
        .checked(on)
        .focusable(true)
        .keyboard_focus_only()
        .size(38.0, 22.0)
        .radius(11.0)
        .fill(if on { ui.accent() } else { ui.t.control_off })
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| change(s, f))
        .child(knob)
}

/// A name, if it is the choice now, and what choosing it does.
type Choice = (&'static str, bool, fn(&mut Settings));

/// One of some choices that exclude one another.
fn choice(key: &'static str, label: &str, options: &[Choice], ui: Ui) -> El {
    let mut control = row()
        .key(key)
        .role("radiogroup")
        .label(label.to_owned())
        .padding(2.0)
        .gap(2.0)
        .radius(radius::MD)
        .fill(ui.t.control_track);
    for (name, selected, f) in options.iter().copied() {
        control = control.child(
            row()
                .key(format!("{key}-{}", name.to_lowercase().replace(' ', "-")))
                .role("radio")
                .label(name)
                .checked(selected)
                .focusable(true)
                .keyboard_focus_only()
                .press_on_return()
                .h(26.0)
                .px(10.0)
                .center()
                .radius(radius::SM)
                .fill(if selected { ui.t.indicator } else { rune::Color::TRANSPARENT })
                .hover(ui.t.hover)
                .on_press(move |s: &mut State| change(s, f))
                .child(text(name).font(type_::LABEL).color(if selected { ui.t.text } else { ui.t.text_secondary })),
        );
    }
    control
}

/// One row: a title, and a note only where the title does not say what the control does.
fn line(key: &'static str, title: &str, note: Option<&str>, control: El, ui: Ui) -> El {
    row()
        .key(format!("setting-{key}"))
        .w_full()
        .min_h(44.0)
        .gap(space::S3)
        .center_y()
        .py(space::S2)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(text(title.to_owned()).font(type_::BODY).color(ui.t.text))
                .children(note.map(|note| text(note.to_owned()).font(type_::LABEL).color(ui.t.text_secondary).wrap())),
        )
        .child(control)
}

const GROUP_GAP: f32 = 20.0;

/// A titled group of rows with a line between each two.
fn group(key: &'static str, title: &str, rows: Vec<El>, ui: Ui) -> El {
    let mut list = col().w_full().px(space::S3).radius(radius::LG).fill(ui.t.card).border(1.0, ui.t.card_border);
    for (i, row) in rows.into_iter().enumerate() {
        if i > 0 {
            list = list.child(separator(ui));
        }
        list = list.child(row);
    }
    col()
        .key(key)
        .w_full()
        .gap(6.0)
        .child(text(title.to_owned()).font(type_::SECTION).color(ui.t.text_secondary).pl(space::S3))
        .child(list)
}

pub(crate) const FORGET_EFFECT: &str = "This PC shows no requests until you pair it again.";

/// The button that removes the pairing. A first press asks, and a second press does it.
pub(crate) fn forget_control(s: &State, ui: Ui) -> El {
    let idle = Press::when(s.snap.busy.is_none());
    let forgetting = s.snap.busy == Some(Busy::Unpair);
    if !s.confirm_forget && !forgetting {
        return button::<State>("forget-vault", "Forget this vault", None, Tone::Plain, idle, ui, |s, _| {
            s.confirm_forget = true
        });
    }
    row()
        .key("forget-confirm-row")
        .gap(space::S2)
        .child(button::<State>("forget-cancel", "Cancel", None, Tone::Plain, idle, ui, |s, _| s.confirm_forget = false))
        .child(button::<State>(
            "forget-confirm",
            if forgetting { "Forgetting…" } else { "Forget" },
            None,
            Tone::Danger,
            Press::of(s.snap.busy.is_none(), forgetting),
            ui,
            |s, _| {
                s.confirm_forget = false;
                s.send(Command::Unpair);
            },
        ))
}

fn vault_group(s: &State, ui: Ui) -> El {
    let idle = s.snap.busy.is_none();
    let locking = s.snap.busy == Some(Busy::Lock);
    let vault = if s.snap.link == Link::Connected { s.snap.vault } else { Vault::Unknown };
    let mut rows = Vec::new();
    match vault {
        Vault::Unlocked => rows.push(line(
            "lock",
            "Unlocked",
            None,
            button::<State>(
                "lock-vault",
                if locking { "Locking…" } else { "Lock" },
                None,
                Tone::Plain,
                Press::of(idle, locking),
                ui,
                |s, _| s.send(Command::LockVault),
            ),
            ui,
        )),
        Vault::Locked => rows.push(line(
            "lock",
            "Locked",
            None,
            button::<State>("unlock-vault", "Unlock…", None, Tone::Plain, Press::when(idle), ui, |s, tx| {
                s.go(Page::Requests);
                tx.focus_when_shown("password", false);
            }),
            ui,
        )),
        Vault::LoggedOut => rows.push(line("lock", "Not signed in to Bitwarden", None, el(), ui)),
        Vault::Unknown => {}
    }
    let fingerprint = wording::fingerprint(&s.snap).map(|fingerprint| format!("Vault fingerprint: {fingerprint}"));
    let (title, note) = if s.confirm_forget {
        ("Forget this vault?", Some(FORGET_EFFECT))
    } else {
        ("This PC is paired", fingerprint.as_deref())
    };
    rows.push(line("forget", title, note, forget_control(s, ui), ui));
    group("vault", "Vault", rows, ui)
}

pub(crate) fn settings_page(s: &State, ui: Ui) -> El {
    let v = s.settings;
    let toggle = |key: &'static str, title: &str, on: bool, f: fn(&mut Settings)| {
        line(key, title, None, switch(key, title, on, ui, f), ui)
    };

    // The corner card and the Windows notification show the same request, so only one is on.
    let show: [Choice; 3] = [
        ("Corner card", v.corner_card, |s| (s.corner_card, s.notifications) = (true, false)),
        ("Notification", v.notifications, |s| (s.corner_card, s.notifications) = (false, true)),
        ("Tray only", !v.corner_card && !v.notifications, |s| (s.corner_card, s.notifications) = (false, false)),
    ];
    let mut app = vec![
        line("show", "Show new requests", None, choice("show", "Show new requests", &show, ui), ui),
        toggle("hotkey", &format!("Open with {}", settings::HOTKEY_LABEL), v.hotkey, |s| s.hotkey = !s.hotkey),
        toggle("on-top", "Keep the window on top", v.always_on_top, |s| s.always_on_top = !s.always_on_top),
    ];
    if cfg!(windows) {
        app.push(toggle("autostart", "Start with Windows", v.start_with_windows, |s| {
            s.start_with_windows = !s.start_with_windows
        }));
    }

    let update_ready = s.snap.update.is_some();
    let updates = vec![
        toggle("auto-update", "Install updates automatically", v.auto_update, |s| s.auto_update = !s.auto_update),
        line(
            "version",
            &format!("Version {} ({})", env!("CARGO_PKG_VERSION"), install::version()),
            None,
            button::<State>(
                "check-update",
                if update_ready { "Install update" } else { "Check for updates" },
                None,
                if update_ready { Tone::Primary } else { Tone::Plain },
                Press::when(s.snap.busy.is_none() && s.snap.link == Link::Connected),
                ui,
                |s, _| s.send(if s.snap.update.is_some() { Command::InstallUpdate } else { Command::CheckUpdate }),
            ),
            ui,
        ),
    ];

    let mut page = col().key("settings").w_full().gap(GROUP_GAP);
    if s.snap.link != Link::NotPaired {
        page = page.child(vault_group(s, ui));
    }
    page = page
        .child(group("app", "App", app, ui))
        .child(group("updates", "Updates", updates, ui))
        .children(
            install::PROBLEM
                .get()
                .map(|problem| text(problem.clone()).key("problem").font(type_::LABEL).color(ui.danger()).wrap()),
        )
        .child(el().h(space::S1));
    col().key("settings-scroll").w_full().grow(1.0).min_h(0.0).scroll(rune::ScrollSpec::default()).child(page)
}
