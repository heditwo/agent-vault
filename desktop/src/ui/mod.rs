//! The window and the corner card.

mod history;
mod requests;
mod settings;
mod widgets;

use rune::{
    Color, Curve, Cx, Easing, El, Key, KeyEvent, Transition, Tx, col, el, row, spacer, text,
    tok::{self, Theme, motion, radius, space, type_},
};

use self::{
    history::history_page,
    requests::{logged_out, setup, status, unlock, update_banner},
    settings::settings_page,
    widgets::{accent, lock_glyph, request},
};
use crate::{
    install,
    net::{Command, Link, Vault},
    state::{Card, Page, Sends, State},
};

pub(crate) const TITLEBAR: f32 = 40.0;

fn titlebar(s: &State, cx: &mut Cx<State>, t: Theme) -> El {
    cx.titlebar_height(TITLEBAR);
    cx.caption_color(t.text);
    let insets = cx.chrome_insets();
    let tab = |key: &'static str, label: &'static str, page: Page| {
        let active = s.page == page;
        row()
            .key(key)
            .role("button")
            .label(label)
            .no_window_drag()
            .h(26.0)
            .px(space::S2)
            .center()
            .radius(radius::SM)
            .fill(if active { t.hover } else { Color::TRANSPARENT })
            .hover(t.hover)
            .press(t.press)
            .on_press(move |s: &mut State| {
                s.page = if s.page == page { Page::Requests } else { page };
                if s.page == Page::History {
                    s.send(Command::LoadHistory);
                }
            })
            .child(text(label).font(type_::LABEL).color(t.text))
    };
    row()
        .key("titlebar")
        .w_full()
        .h(TITLEBAR)
        .center_y()
        .gap(space::S2)
        .pl(insets.leading + space::S3)
        .pr(insets.trailing + space::S2)
        .window_drag()
        .child(lock_glyph(accent(cx.system_dark())))
        .child(text(install::NAME).font(type_::TITLE).color(t.text))
        .child(spacer())
        .child(status(&s.snap, t))
        .child(tab("history-button", "History", Page::History))
        .child(tab("settings-button", "Settings", Page::Settings))
}

pub(crate) fn view(s: &State, cx: &mut Cx<State>) -> El {
    let dark = cx.system_dark();
    let t = tok::theme(dark);
    let mut body = col().key("body").w_full().grow(1.0).min_h(0.0).gap(space::S3).px(space::S6).py(space::S3);
    if let Some(version) = &s.snap.update {
        body = body.child(update_banner(
            version,
            s.snap.busy.as_deref() == Some("update"),
            s.settings.auto_update,
            t,
            dark,
        ));
    }
    if s.page == Page::Settings {
        body = body.child(settings_page(s, t, dark));
    } else if s.page == Page::History {
        body = body.child(history_page(s, t));
    } else if s.snap.link == Link::NotPaired || s.snap.busy.as_deref() == Some("pair") {
        body = body.child(setup(s, t, dark));
    } else {
        if s.snap.link == Link::Connected {
            match s.snap.vault {
                Vault::Locked => body = body.child(unlock(s, t, dark)),
                Vault::LoggedOut => body = body.child(logged_out(t)),
                Vault::Unknown | Vault::Unlocked => {}
            }
        }
        // While a card says that agents cannot get passwords, a line about new requests would
        // say the opposite.
        let usable = !matches!(s.snap.vault, Vault::Locked | Vault::LoggedOut) || s.snap.link != Link::Connected;
        if s.snap.items.is_empty() && usable {
            let note = match &s.snap.link {
                Link::Offline(reason) => reason.clone(),
                _ => "No requests. New requests show here, in the corner of the screen, and in the tray menu.".into(),
            };
            body = body.child(text(note).key("empty").font(type_::BODY).color(t.text_secondary).wrap());
        } else if !s.snap.items.is_empty() {
            for (i, item) in s.snap.items.iter().enumerate() {
                body = body.child(request::<State>(item, &s.snap, t, dark, i == 0));
            }
        }
    }
    if let Some(message) = &s.snap.message {
        body = body.child(text(message.clone()).key("message").font(type_::BODY).color(t.text_secondary).wrap());
    }
    col()
        .key("window")
        .w_full()
        .h_full()
        .fill(t.bg)
        .child(titlebar(s, cx, t))
        .child(el().w_full().h(1.0).fill(t.separator))
        .child(body)
}

pub(crate) fn on_key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let first = s.snap.items.first().map(|i| i.id.clone());
    // Esc in the password field must not deny a request.
    let typing = tx.focused() == Some("password");
    let idle = s.snap.busy.is_none() && s.snap.link == Link::Connected && s.page == Page::Requests && !typing;
    match (&ev.key, first) {
        (Key::Enter, Some(id)) if idle => s.send(Command::Approve(id)),
        (Key::Escape, Some(id)) if idle => s.send(Command::Deny(id)),
        (Key::Command(','), _) => s.page = Page::Settings,
        (Key::Command('w'), _) => tx.close_window(),
        _ => return false,
    }
    true
}

/// The card in the corner of the screen: the first open request.
pub(crate) fn card(c: &Card, cx: &mut Cx<Card>) -> El {
    let dark = cx.system_dark();
    let t = tok::theme(dark);
    let Some(first) = c.snap.items.first() else {
        return el().key("card").w_full().h_full();
    };
    let mut inner = col()
        .key(format!("card-{}", first.id))
        .w_full()
        .gap(space::S2)
        .px(space::S2)
        .py(space::S2)
        .radius(radius::LG + 4.0)
        .fill(t.bg)
        .border(1.0, t.card_border)
        .shadow(10.0, 28.0, t.shadow)
        .transition(Transition::offset(24.0, 0.0).combined(Transition::opacity()))
        .transition_motion(motion::SNAPPY, Curve::tween(0.14, Easing::EASE_IN))
        .child(
            row()
                .px(space::S1)
                .gap(space::S2)
                .center_y()
                .child(lock_glyph(accent(dark)))
                .child(text(install::NAME).font(type_::LABEL).color(t.text_secondary))
                .child(spacer())
                .child(
                    text(match c.snap.items.len() {
                        1 => "1 request".to_owned(),
                        n => format!("{n} requests"),
                    })
                    .font(type_::LABEL)
                    .color(t.text_secondary),
                ),
        )
        .child(request::<Card>(first, &c.snap, t, dark, false));
    if let Some(message) = &c.snap.message {
        inner = inner.child(text(message.clone()).font(type_::LABEL).color(t.text_secondary).wrap());
    }
    col().key("card").w_full().h_full().justify_end().child(inner)
}
