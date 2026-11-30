//! Parts that the window and the corner card share.

use agent_vault_protocol::Item;
use rune::{
    Color, El, col, el, row, text,
    tok::{self, Theme, radius, space, type_},
};

use crate::{
    net::{Busy, Command, Link, Snapshot},
    state::Sends,
    wording::Words,
};

/// The colours of one appearance.
#[derive(Clone, Copy)]
pub(crate) struct Ui {
    pub t: Theme,
    pub dark: bool,
}

impl Ui {
    pub(crate) fn new(dark: bool) -> Self {
        Ui { t: tok::theme(dark), dark }
    }

    pub(crate) fn accent(self) -> Color {
        tok::accent(0, self.dark)
    }

    /// The fill of a frame inside a card: the agent's reason, a command to copy.
    pub(crate) fn well(self) -> Color {
        if self.dark { self.t.control_track } else { rune::oklcha(0.2, 0.01, 265.0, 0.06) }
    }

    pub(crate) fn good(self) -> Color {
        rune::oklch(if self.dark { 0.72 } else { 0.58 }, 0.17, 150.0)
    }

    pub(crate) fn warning(self) -> Color {
        rune::oklch(if self.dark { 0.78 } else { 0.66 }, 0.15, 75.0)
    }

    pub(crate) fn danger(self) -> Color {
        rune::oklch(if self.dark { 0.7 } else { 0.55 }, 0.19, 25.0)
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Tone {
    Primary,
    Plain,
    Danger,
}

/// If a button can be pressed now.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Press {
    Ready,
    /// Another command runs, or the button has nothing to act on.
    Off,
    /// The command of this button runs: it keeps its colour, so that the person sees which
    /// one it is.
    Busy,
}

impl Press {
    pub(crate) fn when(ready: bool) -> Self {
        if ready { Press::Ready } else { Press::Off }
    }

    pub(crate) fn of(ready: bool, busy: bool) -> Self {
        if busy { Press::Busy } else { Press::when(ready) }
    }
}

/// A button. `keycap` names the key that does the same, shown after the label.
pub(crate) fn button<S: 'static>(
    key: impl Into<String>,
    label: &str,
    keycap: Option<&'static str>,
    tone: Tone,
    press: Press,
    ui: Ui,
    f: impl Fn(&mut S, &mut rune::Tx) + 'static,
) -> El {
    let t = ui.t;
    let enabled = press == Press::Ready;
    let (fill, color) = match (tone, press) {
        (_, Press::Off) => (t.control_track, t.text_secondary),
        (Tone::Primary, Press::Busy) => (ui.accent().alpha(0.55), rune::oklch(0.99, 0.0, 0.0)),
        (Tone::Primary, Press::Ready) => (ui.accent(), rune::oklch(0.99, 0.0, 0.0)),
        (Tone::Plain, _) => (t.control_track, t.text),
        (Tone::Danger, _) => (t.control_track, ui.danger()),
    };
    let b = row()
        .key(key.into())
        .role("button")
        .label(label)
        .disabled(!enabled)
        .h(30.0)
        .px(space::S3)
        .gap(space::S2)
        .center()
        .radius(radius::MD)
        .fill(fill)
        .child(text(label.to_owned()).font(type_::LABEL).color(color))
        .children(keycap.filter(|_| enabled).map(|keycap| text(keycap).font(type_::LABEL).color(color.alpha(0.6))));
    if enabled {
        b.focusable(true)
            .keyboard_focus_only()
            .press_on_return()
            .hover(t.hover)
            .press(t.press)
            .press_scale(0.97)
            .on_press_tx(f)
    } else {
        b
    }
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

/// A card with a border, for one subject.
pub(crate) fn panel(key: impl Into<String>, ui: Ui) -> El {
    col()
        .key(key.into())
        .w_full()
        .gap(space::S3)
        .px(space::S3)
        .py(space::S3)
        .radius(radius::LG)
        .fill(ui.t.card)
        .border(1.0, ui.t.card_border)
}

pub(crate) fn separator(ui: Ui) -> El {
    el().w_full().h(1.0).fill(ui.t.separator)
}

/// The facts of a request, each on a line of its own, in the warning colour and never cut.
pub(crate) fn facts(key: &str, facts: &[String], ui: Ui) -> Option<El> {
    (!facts.is_empty()).then(|| {
        col().key(format!("facts-{key}")).w_full().gap(2.0).children(facts.iter().enumerate().map(|(n, fact)| {
            text(fact.clone()).key(format!("fact-{key}-{n}")).font(type_::LABEL).color(ui.warning()).wrap()
        }))
    })
}

/// One open request with its Approve and Deny buttons, without a frame. `keys` shows the keys
/// that answer it. `ready` is false while the request has just come to its place: Approve then
/// waits (see `Shell::send`). `compact` is for the corner card.
pub(crate) fn request<S: Sends + 'static>(
    item: &Item,
    snap: &Snapshot,
    ui: Ui,
    keys: bool,
    ready: bool,
    compact: bool,
) -> El {
    let (item_lines, reason_lines) = if compact { (2, 2) } else { (3, 4) };
    let t = ui.t;
    let words = Words::of(&item.title, &item.prompt, item.parts.as_ref());
    let idle = snap.busy.is_none() && snap.link == Link::Connected;
    let approving = snap.busy == Some(Busy::Approve(item.id.clone()));
    let denying = snap.busy == Some(Busy::Deny(item.id.clone()));
    let (approve, deny) = (item.id.clone(), item.id.clone());
    let actions = row()
        .gap(space::S2)
        .center_y()
        .child(button::<S>(
            format!("approve-{}", item.id),
            if approving { "Approving…" } else { "Approve" },
            keys.then_some("Enter"),
            Tone::Primary,
            Press::of(idle && ready, approving),
            ui,
            move |s, _| s.approve(&approve),
        ))
        .child(button::<S>(
            format!("deny-{}", item.id),
            if denying { "Denying…" } else { "Deny" },
            keys.then_some("Esc"),
            Tone::Plain,
            Press::of(idle, denying),
            ui,
            move |s, _| s.send(Command::Deny(deny.clone())),
        ));
    // The title has no line limit, and a site name with no space breaks at any character:
    // the end of the site says who owns it. The broker limits a site name to 64 characters.
    let mut what = col().w_full().gap(2.0).child(
        row()
            .w_full()
            .gap(space::S2)
            .child(text(words.title).font(type_::TITLE).color(t.text).wrap_anywhere().grow(1.0).shrink().min_w(0.0))
            .children(words.one_use.then(|| text("One use").font(type_::LABEL).color(t.text_secondary))),
    );
    if !words.item.is_empty() {
        what = what.child(text(words.item).font(type_::BODY).color(t.text).wrap().max_lines(item_lines));
    }
    what = what.children(facts(&item.id, &words.facts, ui));
    let mut content = col().w_full().gap(space::S3).child(what);
    if !words.reason.is_empty() {
        // The agent wrote the reason. A frame of its own keeps it apart from the site and the
        // item, which come from the broker and the vault.
        content = content.child(
            col()
                .key(format!("reason-{}", item.id))
                .w_full()
                .gap(2.0)
                .px(space::S2)
                .py(6.0)
                .radius(radius::SM)
                .fill(ui.well())
                .children(
                    (!words.caller.is_empty())
                        .then(|| text(words.caller).font(type_::LABEL).color(t.text_secondary).truncate()),
                )
                .child(text(words.reason).font(type_::BODY).color(t.text).wrap().max_lines(reason_lines)),
        );
    }
    content.child(actions)
}

/// The height of the title bar: a line in the middle of the page is then in the middle of the
/// window.
const TITLEBAR_BALANCE: f32 = 40.0;

/// A line of quiet text in the middle of the page, for a page with nothing to show.
pub(crate) fn quiet(key: &'static str, line: &str, ui: Ui) -> El {
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .center()
        .child(text(line.to_owned()).font(type_::BODY).color(ui.t.text_secondary))
        .child(el().h(TITLEBAR_BALANCE))
}
