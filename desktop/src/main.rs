//! agent-vault desktop: approve agent requests from the tray, a corner card, or a notification.
//! `cargo run -- --snap target/pending.png --scene pending` renders the window headless.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod install;
mod net;
mod settings;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use agent_vault_protocol::{HistoryEntry, Item};
use net::{Command, Link, Snapshot};
use rune::tok::{self, Theme, motion, radius, space, type_};
use rune::{
    App, AppHandle, AppSpec, Color, Curve, Cx, Easing, El, Key, KeyEvent, OverlayHandle, OverlaySpec, Shortcut, ShortcutId,
    TextEdit, Titlebar, Transition, Tray, TrayEvent, TrayIcon, TrayItem, TraySpec, Tx, WindowHandle, col, el, row, spacer,
    text, text_input,
};
use settings::Settings;
use tokio::sync::mpsc::UnboundedSender;

const APP_ID: &str = "agent-vault.desktop";
const TITLEBAR: f32 = 40.0;

/// Everything outside the views: the handles the network thread, the tray, the notifications
/// and the settings switches reach.
struct Shell {
    app: AppHandle<State>,
    overlay: OverlayHandle<Card>,
    commands: UnboundedSender<Command>,
    window: Mutex<Option<WindowHandle>>,
    tray: Mutex<Option<Tray>>,
    hotkey: Mutex<Option<ShortcutId>>,
    settings: Mutex<Settings>,
    snap: Mutex<Snapshot>,
    notified: Mutex<HashSet<String>>,
    auto_update: Arc<std::sync::atomic::AtomicBool>,
}

impl Shell {
    fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    fn settings(&self) -> Settings {
        *self.settings.lock().unwrap()
    }

    fn apply(&self, next: Settings) {
        let previous = std::mem::replace(&mut *self.settings.lock().unwrap(), next);
        next.save();
        self.auto_update.store(next.auto_update, std::sync::atomic::Ordering::Relaxed);
        if next.auto_update && !previous.auto_update {
            self.send(Command::CheckUpdate);
        }
        if let Some(window) = self.window.lock().unwrap().as_ref() {
            window.set_always_on_top(next.always_on_top);
        }
        if previous.start_with_windows != next.start_with_windows {
            install::set_autostart(next.start_with_windows);
        }
        if previous.hotkey != next.hotkey {
            self.set_hotkey(next.hotkey);
        }
        if !next.notifications {
            self.clear_notifications();
        }
        let snap = self.snap.lock().unwrap().clone();
        self.show_overlay(&snap);
    }

    fn set_hotkey(&self, on: bool) {
        let mut slot = self.hotkey.lock().unwrap();
        if let Some(id) = slot.take() {
            let _ = self.app.unregister_shortcut(id);
        }
        if on && let Ok(shortcut) = settings::HOTKEY.parse::<Shortcut>() {
            let app = self.app.clone();
            *slot = self.app.register_shortcut(shortcut, move |_, _| app.open()).ok();
        }
    }

    fn show_overlay(&self, snap: &Snapshot) {
        if self.settings().corner_card && !snap.items.is_empty() { self.overlay.show() } else { self.overlay.hide() }
    }

    fn clear_notifications(&self) {
        let ids: Vec<String> = self.notified.lock().unwrap().drain().collect();
        rune_notify::remove(&ids.iter().map(String::as_str).collect::<Vec<_>>());
    }

    fn notify(&self, snap: &Snapshot) {
        let open: HashSet<String> = snap.items.iter().map(|i| i.id.clone()).collect();
        let mut notified = self.notified.lock().unwrap();
        let gone: Vec<String> = notified.difference(&open).cloned().collect();
        if !gone.is_empty() {
            rune_notify::remove(&gone.iter().map(String::as_str).collect::<Vec<_>>());
            notified.retain(|id| open.contains(id));
        }
        if !self.settings().notifications || rune_notify::app_focused() {
            return;
        }
        for item in &snap.items {
            if notified.insert(item.id.clone()) {
                rune_notify::post(
                    &rune_notify::Notification::new(item.id.clone(), item.title.clone())
                        .body(item.prompt.clone())
                        .info("id", item.id.clone())
                        .action("approve", "Approve")
                        .action("deny", "Deny"),
                );
            }
        }
    }

    fn update_tray(&self, snap: &Snapshot) {
        let guard = self.tray.lock().unwrap();
        let Some(tray) = guard.as_ref() else { return };
        let enabled = snap.busy.is_none() && snap.link == Link::Connected;
        let mut menu = Vec::new();
        for item in snap.items.iter().take(5) {
            let what = short(&item.prompt, 52);
            menu.push(TrayItem::Action { id: format!("approve:{}", item.id), label: format!("Approve  {what}"), enabled });
            menu.push(TrayItem::Action { id: format!("deny:{}", item.id), label: format!("Deny  {what}"), enabled });
            menu.push(TrayItem::Separator);
        }
        if snap.items.is_empty() {
            menu.push(TrayItem::Action { id: "none".into(), label: "No open requests".into(), enabled: false });
            menu.push(TrayItem::Separator);
        }
        menu.push(TrayItem::action("open", "Open Agent Vault"));
        menu.push(TrayItem::action("settings", "Settings"));
        match &snap.update {
            Some(version) => menu.push(TrayItem::action("install-update", format!("Install update ({version})"))),
            None => menu.push(TrayItem::action("update", "Check for updates")),
        }
        menu.push(TrayItem::Separator);
        menu.push(TrayItem::action("quit", "Quit"));
        tray.set_menu(menu);
        let _ = tray.set_icon(tray_icon(!snap.items.is_empty()));
        tray.set_tooltip(&match snap.items.len() {
            0 => "Agent Vault: no open requests".to_owned(),
            1 => "Agent Vault: 1 open request".to_owned(),
            n => format!("Agent Vault: {n} open requests"),
        });
    }

    fn publish(&self, snap: Snapshot) {
        let (new_items, became_unpaired) = {
            let mut last = self.snap.lock().unwrap();
            let known: HashSet<&String> = last.items.iter().map(|i| &i.id).collect();
            let new = snap.items.iter().any(|i| !known.contains(&i.id));
            let unpaired = snap.link == Link::NotPaired && last.link != Link::NotPaired;
            *last = snap.clone();
            (new, unpaired)
        };
        if became_unpaired {
            self.app.open();
        }
        self.show_overlay(&snap);
        self.update_tray(&snap);
        self.notify(&snap);
        let for_overlay = snap.clone();
        self.overlay.update(move |c, tx| {
            if new_items {
                tx.animated();
            }
            c.snap = for_overlay;
        });
        self.app.update(move |s, tx| {
            if new_items {
                tx.animated();
            }
            s.snap = snap;
        });
    }
}

/// The text of a request without its caller label and reason, for menus.
fn short(prompt: &str, max: usize) -> String {
    let body = prompt.split_once("] ").map_or(prompt, |(_, rest)| rest);
    let body = body.split(". Reason:").next().unwrap_or(body);
    if body.chars().count() > max { format!("{}…", body.chars().take(max - 1).collect::<String>()) } else { body.to_owned() }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Page {
    #[default]
    Requests,
    History,
    Settings,
}

#[derive(Default)]
struct State {
    snap: Snapshot,
    ticket: TextEdit,
    page: Page,
    settings: Settings,
    shell: Option<Arc<Shell>>,
}

#[derive(Default)]
struct Card {
    snap: Snapshot,
    shell: Option<Arc<Shell>>,
}

trait Sends {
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

fn accent(dark: bool) -> Color {
    tok::accent(0, dark)
}

fn button<S: 'static>(key: String, label: &str, primary: bool, enabled: bool, t: Theme, dark: bool, f: impl Fn(&mut S) + 'static) -> El {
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

fn request<S: Sends + 'static>(item: &Item, snap: &Snapshot, t: Theme, dark: bool, hint: bool) -> El {
    let idle = snap.busy.is_none() && snap.link == Link::Connected;
    let working = snap.busy.as_deref() == Some(item.id.as_str());
    let (approve, deny) = (item.id.clone(), item.id.clone());
    let mut actions = row()
        .gap(space::S2)
        .center_y()
        .child(button::<S>(format!("approve-{}", item.id), if working { "Working…" } else { "Approve" }, true, idle, t, dark, move |s| {
            s.send(Command::Approve(approve.clone()))
        }))
        .child(button::<S>(format!("deny-{}", item.id), "Deny", false, idle, t, dark, move |s| s.send(Command::Deny(deny.clone()))));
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

fn status(snap: &Snapshot, t: Theme) -> El {
    let (label, color) = match &snap.link {
        Link::Starting => ("Starting", t.text_secondary),
        Link::NotPaired => ("Not paired", rune::oklch(0.75, 0.15, 75.0)),
        Link::Connecting => ("Connecting", t.text_secondary),
        Link::Connected => ("Connected", rune::oklch(0.7, 0.17, 150.0)),
        Link::Offline(_) => ("Offline", rune::oklch(0.65, 0.2, 25.0)),
    };
    row()
        .key("status")
        .gap(space::S1)
        .center_y()
        .child(el().size(7.0, 7.0).radius(3.5).fill(color))
        .child(text(label).font(type_::LABEL).color(t.text_secondary))
}

fn setup(s: &State, t: Theme, dark: bool) -> El {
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

fn switch(key: &'static str, on: bool, dark: bool, t: Theme, f: fn(&mut Settings)) -> El {
    let knob = el().key(format!("{key}-knob")).size(18.0, 18.0).radius(9.0).fill(t.knob).absolute(if on { 18.0 } else { 2.0 }, 2.0);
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

fn settings_page(s: &State, t: Theme, dark: bool) -> El {
    let v = s.settings;
    let mut rows = col()
        .key("settings")
        .w_full()
        .px(space::S3)
        .py(space::S1)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(setting("on-top", "Keep window on top", "The Agent Vault window stays above other windows.", v.always_on_top, dark, t, |s| {
            s.always_on_top = !s.always_on_top
        }))
        .child(setting("card", "Corner card", "Show new requests in a card in the corner of the screen.", v.corner_card, dark, t, |s| {
            s.corner_card = !s.corner_card;
            if s.corner_card {
                s.notifications = false;
            }
        }))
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
            &format!("{} opens Agent Vault from anywhere. In the window, Enter approves and Esc denies.", settings::HOTKEY_LABEL),
            v.hotkey,
            dark,
            t,
            |s| s.hotkey = !s.hotkey,
        ));
    if cfg!(windows) {
        rows = rows.child(setting("autostart", "Start with Windows", "Start Agent Vault when you sign in.", v.start_with_windows, dark, t, |s| {
            s.start_with_windows = !s.start_with_windows
        }));
    }
    col()
        .w_full()
        .gap(space::S3)
        .child(rows)
        .child(
            row()
                .w_full()
                .gap(space::S3)
                .center_y()
                .child(text(format!("{} {} ({})", install::NAME, env!("CARGO_PKG_VERSION"), install::version())).key("version").font(type_::LABEL).color(t.text_secondary))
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
        .children(s.snap.message.clone().map(|message| text(message).key("update-message").font(type_::LABEL).color(t.text_secondary).wrap()))
        .children(install::PROBLEM.get().map(|problem| text(problem.clone()).key("problem").font(type_::LABEL).color(t.text_secondary).wrap()))
}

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

fn lock_glyph(color: Color) -> El {
    col()
        .key("glyph")
        .w(14.0)
        .h(16.0)
        .items_center()
        .child(el().size(9.0, 8.0).radius(4.5).border(2.0, color))
        .child(el().size(14.0, 9.0).radius(2.5).fill(color).offset(0.0, -2.0))
}

fn ago(time: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(time);
    match now.saturating_sub(time) {
        0..60 => "just now".into(),
        s @ 60..3600 => format!("{} min ago", s / 60),
        s @ 3600..86400 => format!("{} h ago", s / 3600),
        s => format!("{} d ago", s / 86400),
    }
}

fn history_row(entry: &HistoryEntry, i: usize, t: Theme) -> El {
    let (label, color) = match entry.status.as_str() {
        "approved" => ("Approved", rune::oklch(0.7, 0.17, 150.0)),
        "denied" => ("Denied", rune::oklch(0.65, 0.2, 25.0)),
        "expired" => ("Expired", t.text_secondary),
        "undelivered" => ("Not delivered", t.text_secondary),
        _ => ("Error", rune::oklch(0.65, 0.2, 25.0)),
    };
    let by = match entry.by.as_str() {
        "" => String::new(),
        "phone" => " · on phone".into(),
        "earlier approval" => " · earlier approval".into(),
        device => format!(" · on {device}"),
    };
    col()
        .key(format!("history-{i}"))
        .w_full()
        .gap(2.0)
        .py(space::S2)
        .child(
            row()
                .w_full()
                .gap(space::S2)
                .center_y()
                .child(row().px(6.0).h(18.0).center().radius(9.0).fill(color.alpha(0.16)).child(text(label).font(type_::LABEL).color(color)))
                .child(text(entry.title.clone()).font(type_::LABEL).color(t.text).truncate())
                .child(spacer())
                .child(text(format!("{}{by}", ago(entry.time))).font(type_::LABEL).color(t.text_secondary)),
        )
        .child(text(entry.prompt.clone()).font(type_::LABEL).color(t.text_secondary).wrap().max_lines(2))
}

fn history_page(s: &State, t: Theme) -> El {
    let Some(entries) = &s.snap.history else {
        return text("Loading…").key("history-loading").font(type_::BODY).color(t.text_secondary);
    };
    if entries.is_empty() {
        return text("No finished requests yet.").key("history-empty").font(type_::BODY).color(t.text_secondary);
    }
    let mut list = col().key("history").w_full().px(space::S3).radius(radius::LG).fill(t.card).border(1.0, t.card_border);
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            list = list.child(el().w_full().h(1.0).fill(t.separator));
        }
        list = list.child(history_row(entry, i, t));
    }
    col().key("history-scroll").w_full().grow(1.0).min_h(0.0).scroll(rune::ScrollSpec::default()).child(list)
}

fn update_banner(version: &str, busy: bool, auto: bool, t: Theme, dark: bool) -> El {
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
        .child(button::<State>("install-update".into(), if busy { "Installing…" } else { "Install" }, true, !busy, t, dark, |s| {
            s.send(Command::InstallUpdate)
        }))
}

fn view(s: &State, cx: &mut Cx<State>) -> El {
    let dark = cx.system_dark();
    let t = tok::theme(dark);
    let mut body = col().key("body").w_full().grow(1.0).min_h(0.0).gap(space::S3).px(space::S6).py(space::S3);
    if let Some(version) = &s.snap.update {
        body = body.child(update_banner(version, s.snap.busy.as_deref() == Some("update"), s.settings.auto_update, t, dark));
    }
    if s.page == Page::Settings {
        body = body.child(settings_page(s, t, dark));
    } else if s.page == Page::History {
        body = body.child(history_page(s, t));
    } else if s.snap.link == Link::NotPaired || s.snap.busy.as_deref() == Some("pair") {
        body = body.child(setup(s, t, dark));
    } else if s.snap.items.is_empty() {
        let note = match &s.snap.link {
            Link::Offline(reason) => reason.clone(),
            _ => "No requests. New requests show here, in the corner of the screen, and in the tray menu.".into(),
        };
        body = body.child(text(note).key("empty").font(type_::BODY).color(t.text_secondary).wrap());
    } else {
        for (i, item) in s.snap.items.iter().enumerate() {
            body = body.child(request::<State>(item, &s.snap, t, dark, i == 0));
        }
    }
    if let Some(message) = &s.snap.message {
        body = body.child(text(message.clone()).key("message").font(type_::BODY).color(t.text_secondary).wrap());
    }
    col().key("window").w_full().h_full().fill(t.bg).child(titlebar(s, cx, t)).child(el().w_full().h(1.0).fill(t.separator)).child(body)
}

fn on_key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let first = s.snap.items.first().map(|i| i.id.clone());
    let idle = s.snap.busy.is_none() && s.snap.link == Link::Connected && s.page == Page::Requests;
    match (&ev.key, first) {
        (Key::Enter, Some(id)) if idle => s.send(Command::Approve(id)),
        (Key::Escape, Some(id)) if idle => s.send(Command::Deny(id)),
        (Key::Command(','), _) => s.page = Page::Settings,
        (Key::Command('w'), _) => tx.close_window(),
        _ => return false,
    }
    true
}

fn card(c: &Card, cx: &mut Cx<Card>) -> El {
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
                .child(text(match c.snap.items.len() {
                    1 => "1 request".to_owned(),
                    n => format!("{n} requests"),
                }).font(type_::LABEL).color(t.text_secondary)),
        )
        .child(request::<Card>(first, &c.snap, t, dark, false));
    if let Some(message) = &c.snap.message {
        inner = inner.child(text(message.clone()).font(type_::LABEL).color(t.text_secondary).wrap());
    }
    col().key("card").w_full().h_full().justify_end().child(inner)
}

fn sample(s: &mut State) {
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

fn tray_icon(alert: bool) -> TrayIcon {
    let pixels: &[u8] = if alert { include_bytes!("../assets/tray-alert-32.rgba") } else { include_bytes!("../assets/tray-32.rgba") };
    TrayIcon::rgba(32, 32, pixels.to_vec())
}

#[allow(dead_code)]
fn drawn_tray_icon(alert: bool) -> TrayIcon {
    const SIZE: u32 = 32;
    let rgb = if alert { [245, 158, 11] } else { [34, 170, 90] };
    let mut pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let body = (fx >= 6.0 && fx <= 26.0 && fy >= 14.0 && fy <= 28.0) as u8 as f32;
            let d = ((fx - 16.0).powi(2) + (fy - 14.0).powi(2)).sqrt();
            let shackle = if fy <= 14.0 { (1.5 - (d - 7.0).abs()).clamp(0.0, 1.0) } else { 0.0 };
            let hole = ((fx - 16.0).powi(2) + (fy - 20.0).powi(2)).sqrt() < 2.2 || (fx - 16.0).abs() < 1.0 && fy > 20.0 && fy < 24.5;
            let alpha = if hole && body > 0.0 { 0.0 } else { body.max(shackle) };
            let i = ((y * SIZE + x) * 4) as usize;
            pixels[i..i + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], (alpha * 255.0) as u8]);
        }
    }
    TrayIcon::rgba(SIZE, SIZE, pixels)
}

/// Rune leaves the window without an icon; give it the one embedded in the executable, for the
/// taskbar and Alt+Tab.
#[cfg(windows)]
fn set_window_icon(window: &WindowHandle) {
    if let Ok(Some(hwnd)) = window.with_raw_handle(|handle| match handle.as_raw() {
        raw_window_handle::RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }) {
        install::set_window_icon(hwnd);
    }
}

fn main() {
    let headless = std::env::args().any(|a| a.starts_with("--snap") || a.starts_with("--tree") || a == "--list-scenes" || a.starts_with("--script"));
    if !headless {
        let icon = net::dir().join("icon.png");
        if !icon.exists() {
            let _ = std::fs::create_dir_all(net::dir());
            let _ = std::fs::write(&icon, include_bytes!("../assets/icon-256.png"));
        }
        let _ = rune_notify::register(&rune_notify::Identity::new(APP_ID, install::NAME).icon(icon));
        let after_update = std::env::args().any(|a| a == "--after-update");
        let mut claimed = false;
        if !install::prepare(|| {
            claimed = rune::single_instance(APP_ID);
            claimed
        }) {
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(if after_update { 15 } else { 0 });
        while !claimed {
            claimed = rune::single_instance(APP_ID);
            if claimed || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        if !claimed {
            return;
        }
    }

    let settings = Settings::load();
    let mut app = App::new(AppSpec::<State> {
        scenes: &[
            ("setup", |s| s.snap.link = Link::NotPaired),
            ("pending", sample),
            ("empty", |s| s.snap.link = Link::Connected),
            ("offline", |s| s.snap.link = Link::Offline("Cannot reach the vault: timed out".into())),
            ("settings", |s| {
                s.snap.link = Link::Connected;
                s.page = Page::Settings;
            }),
            ("history", |s| {
                s.snap.link = Link::Connected;
                s.page = Page::History;
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                s.snap.history = Some(vec![
                    HistoryEntry { time: now - 40, title: "Agent wants a password".into(), prompt: "[diamondcatz …4f2a] github.com: GitHub (hedi). Reason: Sign in to check Actions".into(), status: "approved".into(), by: "Windows PC".into() },
                    HistoryEntry { time: now - 300, title: "Agent wants a card (one use)".into(), prompt: "[shop …9c1d] shop.example: card Visa (Visa •••• 4242). Reason: Pay for order 1234".into(), status: "denied".into(), by: "phone".into() },
                    HistoryEntry { time: now - 3900, title: "INSTALL new agent-vault code?".into(), prompt: "Commit 4d3079e \"Give the desktop app an icon\". Broker unchanged. Desktop app fb4c7093d222.".into(), status: "approved".into(), by: "Windows PC".into() },
                    HistoryEntry { time: now - 90000, title: "Agent wants identity info".into(), prompt: "[shop …9c1d] www.uniqlo.com: identity Me. Reason: Fill shipping address".into(), status: "expired".into(), by: "".into() },
                ]);
            }),
            ("update", |s| {
                sample(s);
                s.snap.update = Some("2408c73".into());
            }),
        ],
        on_key: Some(on_key),
        min_size: Some((520.0, 380.0)),
        ..AppSpec::new(install::NAME, (580.0, 560.0), || State { settings: Settings::load(), ..State::default() }, view)
    })
    .titlebar(Titlebar::new(TITLEBAR))
    .keep_running()
    .windowless();
    if headless {
        return app.run();
    }

    let overlay: OverlayHandle<Card> = app.overlay(
        OverlaySpec {
            name: "agent-vault-request",
            size: (380.0, 240.0),
            edge: rune::ScreenEdge::Bottom,
            margin: 16.0,
            align: rune::Align::End,
            inset: 16.0,
            interactive: true,
            view: card,
        },
        Card::default(),
    );

    let shell_slot: Arc<Mutex<Option<Arc<Shell>>>> = Arc::default();
    let publish_slot = shell_slot.clone();
    let auto_update = Arc::new(std::sync::atomic::AtomicBool::new(settings.auto_update));
    let commands = net::start(
        Box::new(move |snap: Snapshot| {
            if let Some(shell) = publish_slot.lock().unwrap().clone() {
                shell.publish(snap);
            }
        }),
        auto_update.clone(),
    );
    let shell = Arc::new(Shell {
        app: app.handle(),
        overlay: overlay.clone(),
        commands,
        window: Mutex::new(None),
        tray: Mutex::new(None),
        hotkey: Mutex::new(None),
        settings: Mutex::new(settings),
        snap: Mutex::new(Snapshot::default()),
        notified: Mutex::new(HashSet::new()),
        auto_update,
    });
    *shell_slot.lock().unwrap() = Some(shell.clone());

    let on_window = shell.clone();
    app = app.on_window(move |window| {
        #[cfg(windows)]
        set_window_icon(window);
        window.set_always_on_top(on_window.settings().always_on_top);
        *on_window.window.lock().unwrap() = Some(window.clone());
    });

    let for_state = shell.clone();
    app.handle().update(move |s, _| s.shell = Some(for_state));
    let for_card = shell.clone();
    overlay.update(move |c, _| c.shell = Some(for_card));

    let clicks = shell.clone();
    rune_notify::on_click(move |click| {
        let id = click.get("id").map(str::to_owned);
        match (click.action(), id) {
            (Some("approve"), Some(id)) => clicks.send(Command::Approve(id)),
            (Some("deny"), Some(id)) => clicks.send(Command::Deny(id)),
            _ => clicks.app.open(),
        }
    });

    let menu = shell.clone();
    let tray = Tray::new(
        TraySpec::new(APP_ID, install::NAME, tray_icon(false))
            .tooltip("Agent Vault: no open requests")
            .menu(vec![TrayItem::action("open", "Open Agent Vault"), TrayItem::Separator, TrayItem::action("quit", "Quit")]),
        move |event| match event {
            TrayEvent::Activate { .. } => menu.app.open(),
            TrayEvent::Menu(id) => match id.split_once(':') {
                Some(("approve", item)) => menu.send(Command::Approve(item.to_owned())),
                Some(("deny", item)) => menu.send(Command::Deny(item.to_owned())),
                _ => match id.as_str() {
                    "open" => menu.app.open(),
                    "settings" => {
                        menu.app.update(|s, _| s.page = Page::Settings);
                        menu.app.open();
                    }
                    "update" => menu.send(Command::CheckUpdate),
                    "install-update" => menu.send(Command::InstallUpdate),
                    "quit" => menu.app.quit(),
                    _ => {}
                },
            },
            _ => {}
        },
    );
    *shell.tray.lock().unwrap() = tray.ok();
    shell.update_tray(&Snapshot::default());
    if settings.hotkey {
        let hotkey = shell.clone();
        app.handle().update(move |_, _| hotkey.set_hotkey(true));
    }
    if cfg!(windows) && !settings.start_with_windows {
        install::set_autostart(false);
    }
    app.run();
}
