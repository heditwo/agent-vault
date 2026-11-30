//! The window and the corner card.

use std::collections::HashSet;

mod history;
mod requests;
mod settings;
mod widgets;

use rune::{
    Curve, Cx, Easing, El, Key, KeyEvent, Transition, Tx, col, el, row, spacer, text,
    tok::{motion, radius, space, type_},
};

use self::{
    history::history_page,
    requests::{logged_out, offline, setup, status, unlock, update_banner},
    settings::settings_page,
    widgets::{Ui, lock_glyph, panel, quiet, request},
};
use crate::{
    install,
    net::{Command, Link, Notice, Snapshot, Vault},
    state::{Card, Page, Sends, State},
    wording,
};

pub(crate) const TITLEBAR: f32 = 40.0;

/// The corner card, and the room around it for its shadow. The card's window takes the height of
/// the card, so that a long site name and the facts of a request are never cut.
pub(crate) const CARD_WIDTH: f32 = 380.0;
pub(crate) const CARD_ROOM: f32 = 16.0;

fn tab(s: &State, key: &'static str, label: &'static str, page: Page, ui: Ui) -> El {
    let active = s.page == page;
    let open = s.snap.items.len();
    let badge = (page == Page::Requests && open > 0).then(|| {
        row()
            .key("open-count")
            .h(16.0)
            .min_w(16.0)
            .px(5.0)
            .center()
            .radius(8.0)
            .fill(ui.accent())
            .child(text(open.to_string()).font(type_::SECTION).color(rune::oklch(0.99, 0.0, 0.0)))
    });
    row()
        .key(key)
        .role("tab")
        .label(label)
        .checked(active)
        .focusable(true)
        .keyboard_focus_only()
        .press_on_return()
        .no_window_drag()
        .h(26.0)
        .px(space::S2)
        .gap(6.0)
        .center()
        .radius(radius::SM)
        .fill(if active { ui.t.control_track } else { rune::Color::TRANSPARENT })
        .hover(ui.t.hover)
        .press(ui.t.press)
        .on_press(move |s: &mut State| s.go(page))
        .child(text(label).font(type_::LABEL).color(if active { ui.t.text } else { ui.t.text_secondary }))
        .children(badge)
}

fn titlebar(s: &State, cx: &mut Cx<State>, ui: Ui) -> El {
    cx.titlebar_height(TITLEBAR);
    cx.caption_color(ui.t.text);
    let insets = cx.chrome_insets();
    row()
        .key("titlebar")
        .w_full()
        .h(TITLEBAR)
        .center_y()
        .gap(space::S1)
        .pl(insets.leading + space::S3)
        .pr(insets.trailing + space::S3)
        .window_drag()
        .child(lock_glyph(ui.accent()))
        .child(el().w(space::S1))
        .child(tab(s, "requests-button", "Requests", Page::Requests, ui))
        .child(tab(s, "history-button", "History", Page::History, ui))
        .child(tab(s, "settings-button", "Settings", Page::Settings, ui))
        .child(spacer())
        .child(status(&s.snap, ui))
}

/// True when Enter approves and Esc denies the first request. Not while the vault is locked:
/// Enter then belongs to the password field. Enter also waits until the first request is ready.
fn answers_with_keys(s: &State) -> bool {
    s.snap.busy.is_none() && s.snap.link == Link::Connected && s.snap.vault != Vault::Locked && s.page == Page::Requests
}

fn requests_page(s: &State, ui: Ui) -> El {
    let snap = &s.snap;
    let mut top: Vec<El> = Vec::new();
    if let Some(version) = &snap.update {
        top.push(update_banner(version, s, ui));
    }
    match (&snap.link, snap.vault) {
        (Link::NotPaired, _) => top.push(setup(s, ui)),
        (Link::Offline(reason), _) => top.push(offline(reason, s, ui)),
        (Link::Connected, Vault::Locked) => top.push(unlock(s, ui)),
        (Link::Connected, Vault::LoggedOut) => top.push(logged_out(ui)),
        _ => {}
    }
    for (i, item) in snap.items.iter().enumerate() {
        let ready = s.ready.contains(&item.id);
        top.push(
            panel(format!("request-{}", item.id), ui)
                .child(request::<State>(item, snap, ui, i == 0 && ready && answers_with_keys(s), ready, false))
                .transition(Transition::offset(0.0, 10.0).combined(Transition::opacity()))
                .transition_motion(motion::SNAPPY, Curve::tween(0.12, Easing::EASE_IN)),
        );
    }
    if top.is_empty() {
        let line = if snap.link == Link::Connecting { "Connecting to the vault…" } else { "No requests" };
        return quiet("empty", line, ui);
    }
    col()
        .key("requests-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(rune::ScrollSpec::default())
        .child(col().key("requests").w_full().gap(space::S3).children(top))
}

/// The result of a command, over the bottom of the window. A press removes it.
fn notice_bar<S: Sends + 'static>(notice: &Notice, ui: Ui) -> El {
    let edge = if notice.error { ui.danger().alpha(0.45) } else { ui.t.card_border };
    row()
        .key("notice")
        .role("button")
        .label("Dismiss")
        .description(notice.text.clone())
        .w_full()
        .px(space::S3)
        .py(space::S2)
        .radius(radius::MD)
        .fill(ui.t.card)
        .border(1.0, edge)
        .shadow(6.0, 18.0, ui.t.shadow_soft)
        .hover(ui.t.hover)
        .transition(Transition::offset(0.0, 8.0).combined(Transition::opacity()))
        .transition_motion(motion::SNAPPY, Curve::tween(0.12, Easing::EASE_IN))
        .on_press(|s: &mut S| s.send(Command::DismissNotice))
        .child(text(notice.text.clone()).font(type_::LABEL).color(ui.t.text).wrap().max_lines(3).grow(1.0))
}

pub(crate) fn view(s: &State, cx: &mut Cx<State>) -> El {
    let ui = Ui::new(cx.system_dark());
    if s.card_preview {
        return el().key("card-preview").w_full().h_full().fill(ui.t.bg).center().child(
            el().key("card-window").w(CARD_WIDTH + 2.0 * CARD_ROOM).child(card_view::<State>(&s.snap, &s.ready, ui)),
        );
    }
    let page = match s.page {
        Page::Settings => settings_page(s, ui),
        Page::History => history_page(s, ui),
        Page::Requests => requests_page(s, ui),
    };
    let body = col().key("body").w_full().grow(1.0).min_h(0.0).px(space::S6).pt(space::S3).child(page);
    col()
        .key("window")
        .w_full()
        .h_full()
        .fill(ui.t.bg)
        .child(titlebar(s, cx, ui))
        .child(el().w_full().h(1.0).fill(ui.t.separator))
        .child(body)
        .children(s.snap.notice.as_ref().map(|notice| {
            let place = el().key("notice-place").pin(Some(space::S6), None, Some(space::S6), Some(space::S3));
            place.child(notice_bar::<State>(notice, ui))
        }))
}

pub(crate) fn on_key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let first = s.snap.items.first().map(|i| i.id.clone());
    // Enter and Esc in a text field belong to the field: they must not answer a request.
    let typing = matches!(tx.focused(), Some("password" | "ticket"));
    let idle = answers_with_keys(s) && !typing;
    match (&ev.key, first) {
        (Key::Escape, _) if s.confirm_forget => s.confirm_forget = false,
        (Key::Escape, _) if s.checked_ticket().is_some() => s.ticket_check = None,
        // A held key repeats, and a repeat must not answer the request that comes next. Rune
        // drops the repeats only for its own buttons.
        (Key::Enter | Key::Escape, Some(_)) if idle && tx.key_repeat() => {}
        (Key::Enter, Some(id)) if idle => s.approve(&id),
        (Key::Escape, Some(id)) if idle => s.send(Command::Deny(id)),
        (Key::Command(','), _) => s.go(Page::Settings),
        (Key::Command('w'), _) => tx.close_window(),
        _ => return false,
    }
    true
}

/// The first open request, in a card of its own with the app's name.
fn card_view<S: Sends + 'static>(snap: &Snapshot, ready: &HashSet<String>, ui: Ui) -> El {
    let root = col().key("card").w_full().padding(CARD_ROOM);
    let Some(first) = snap.items.first() else {
        return root;
    };
    let more = snap.items.len() - 1;
    let inner = col()
        .key(format!("card-{}", first.id))
        .w_full()
        .gap(space::S3)
        .px(space::S3)
        .py(space::S3)
        .radius(radius::LG + 2.0)
        .fill(ui.t.card)
        .border(1.0, ui.t.card_border)
        .shadow(4.0, CARD_ROOM - 4.0, ui.t.shadow)
        .transition(Transition::offset(24.0, 0.0).combined(Transition::opacity()))
        .transition_motion(motion::SNAPPY, Curve::tween(0.14, Easing::EASE_IN))
        .child(
            row()
                .gap(space::S2)
                .center_y()
                .child(lock_glyph(ui.accent()))
                .child(text(install::NAME).font(type_::LABEL).color(ui.t.text_secondary))
                .child(spacer())
                .children((more > 0).then(|| {
                    text(wording::count(more, "more request", "more requests"))
                        .key("card-more")
                        .font(type_::LABEL)
                        .color(ui.t.text_secondary)
                })),
        )
        .child(request::<S>(first, snap, ui, false, ready.contains(&first.id), true))
        .children(snap.notice.as_ref().map(|notice| {
            text(notice.text.clone())
                .key("card-notice")
                .font(type_::LABEL)
                .color(if notice.error { ui.danger() } else { ui.t.text_secondary })
                .wrap()
                .max_lines(2)
        }));
    root.child(inner)
}

/// The card in the corner of the screen.
pub(crate) fn card(c: &Card, cx: &mut Cx<Card>) -> El {
    card_view::<Card>(&c.snap, &c.ready, Ui::new(cx.system_dark()))
}
