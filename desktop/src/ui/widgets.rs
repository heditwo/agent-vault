//! Parts that the window and the corner card share.

use agent_vault_protocol::Item;
use rune::{
    Color, Curve, Easing, El, Transition, col, el, row, spacer, text,
    tok::{self, Theme, motion, radius, space, type_},
};

use crate::{
    net::{Command, Link, Snapshot},
    state::Sends,
};

pub(crate) fn accent(dark: bool) -> Color {
    tok::accent(0, dark)
}

pub(crate) fn button<S: 'static>(
    key: String,
    label: &str,
    primary: bool,
    enabled: bool,
    t: Theme,
    dark: bool,
    f: impl Fn(&mut S) + 'static,
) -> El {
    let fill = if primary { accent(dark) } else { t.card };
    let color = if primary { rune::oklch(0.99, 0.0, 0.0) } else { t.text };
    let b = row()
        .key(key)
        .role("button")
        .label(label)
        .h(30.0)
        .px(space::S3)
        .center()
        .radius(radius::MD)
        .fill(fill)
        .border(1.0, if primary { fill } else { t.card_border })
        .opacity(if enabled { 1.0 } else { 0.5 })
        .child(text(label.to_owned()).font(type_::LABEL).color(color));
    if enabled { b.hover(t.hover).press(t.press).press_scale(0.97).on_press(f) } else { b }
}

pub(crate) fn lock_glyph(color: Color) -> El {
    col()
        .key("glyph")
        .w(14.0)
        .h(16.0)
        .items_center()
        .child(el().size(9.0, 8.0).radius(4.5).border(2.0, color))
        .child(el().size(14.0, 9.0).radius(2.5).fill(color).offset(0.0, -2.0))
}

/// One open request with its Approve and Deny buttons.
pub(crate) fn request<S: Sends + 'static>(item: &Item, snap: &Snapshot, t: Theme, dark: bool, hint: bool) -> El {
    let idle = snap.busy.is_none() && snap.link == Link::Connected;
    let working = snap.busy.as_deref() == Some(item.id.as_str());
    let (approve, deny) = (item.id.clone(), item.id.clone());
    let mut actions = row()
        .gap(space::S2)
        .center_y()
        .child(button::<S>(
            format!("approve-{}", item.id),
            if working { "Working…" } else { "Approve" },
            true,
            idle,
            t,
            dark,
            move |s| s.send(Command::Approve(approve.clone())),
        ))
        .child(button::<S>(format!("deny-{}", item.id), "Deny", false, idle, t, dark, move |s| {
            s.send(Command::Deny(deny.clone()))
        }));
    if hint {
        actions = actions.child(spacer()).child(text("Enter · Esc").font(type_::LABEL).color(t.text_secondary));
    }
    row()
        .key(format!("request-{}", item.id))
        .w_full()
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .clip_rounded(radius::LG)
        .transition(Transition::offset(0.0, 10.0).combined(Transition::opacity()))
        .transition_motion(motion::SNAPPY, Curve::tween(0.12, Easing::EASE_IN))
        .child(el().w(3.0).h_full().fill(accent(dark)))
        .child(
            col()
                .grow(1.0)
                .gap(space::S2)
                .px(space::S3)
                .py(space::S3)
                .child(text(item.title.clone()).font(type_::TITLE).color(t.text))
                .child(text(item.prompt.clone()).font(type_::BODY).color(t.text_secondary).wrap().max_lines(4))
                .child(actions),
        )
}
