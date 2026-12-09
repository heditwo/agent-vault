//! Everything outside the views: the tray, the corner card, the notifications, the hotkey and
//! the settings. The network thread publishes each change here.

use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use agent_vault_protocol::Item;
use rune::{AppHandle, OverlayHandle, Shortcut, ShortcutId, Tray, TrayIcon, TrayItem, WindowHandle};
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    install,
    net::{Command, Link, Snapshot, Vault},
    settings::{self, Settings},
    state::{Card, Page, State},
    wording::{self, Words},
};

/// The most requests that the tray menu lists. The window shows all of them.
const MENU_REQUESTS: usize = 3;
/// How long the window title of a notification and the line of a request in the tray menu can be.
const LINE: usize = 64;

/// How long a request must keep its place in the list before it can be approved.
const SETTLE: Duration = Duration::from_secs(1);

/// When each open request came to its place in the list. When a request goes away (it expired,
/// or the phone answered it), the next one takes its place under the pointer and the Enter key.
/// A request can be approved only after it kept its place for [`SETTLE`], so a press meant for
/// the request that went away does not approve the next one. A Deny needs no wait: the agent
/// can ask again.
#[derive(Default)]
pub(crate) struct Places(Vec<(String, Instant)>);

impl Places {
    fn note(&mut self, items: &[Item], now: Instant) {
        self.0 = items
            .iter()
            .enumerate()
            .map(|(i, item)| match self.0.get(i) {
                Some((id, since)) if *id == item.id => (item.id.clone(), *since),
                _ => (item.id.clone(), now),
            })
            .collect();
    }

    fn ready(&self, items: &[Item], now: Instant) -> HashSet<String> {
        items
            .iter()
            .zip(&self.0)
            .filter(|(item, (id, since))| item.id == *id && now.duration_since(*since) >= SETTLE)
            .map(|(item, _)| item.id.clone())
            .collect()
    }

    /// When the next request becomes ready.
    fn next(&self, now: Instant) -> Option<Instant> {
        self.0.iter().map(|(_, since)| *since + SETTLE).filter(|at| *at > now).min()
    }
}

/// The handles that the network thread, the tray, the notifications and the settings switches
/// reach.
pub(crate) struct Shell {
    pub(crate) app: AppHandle<State>,
    pub(crate) overlay: OverlayHandle<Card>,
    pub(crate) commands: UnboundedSender<Command>,
    pub(crate) window: Mutex<Option<WindowHandle>>,
    pub(crate) tray: Mutex<Option<Tray>>,
    pub(crate) hotkey: Mutex<Option<ShortcutId>>,
    pub(crate) settings: Mutex<Settings>,
    pub(crate) snap: Mutex<Snapshot>,
    pub(crate) notified: Mutex<HashSet<String>>,
    pub(crate) auto_update: Arc<AtomicBool>,
    /// Lock it before `snap`.
    pub(crate) places: Mutex<Places>,
    /// The next time a request becomes ready, for the one settle thread.
    pub(crate) settle_deadline: Mutex<Option<Instant>>,
    /// True while the settle thread runs.
    pub(crate) settle_running: AtomicBool,
}

impl Shell {
    /// Every approval comes here, from the window, the corner card, the tray and the
    /// notifications, so each one waits until its request kept its place for [`SETTLE`].
    pub(crate) fn send(&self, command: Command) {
        if let Command::Approve(id) = &command
            && !self.ready_now(id)
        {
            return;
        }
        let _ = self.commands.send(command);
    }

    fn ready_now(&self, id: &str) -> bool {
        let places = self.places.lock().unwrap();
        let snap = self.snap.lock().unwrap();
        places.ready(&snap.items, Instant::now()).contains(id)
    }

    /// Approves from a notification. False when the request is not ready.
    pub(crate) fn approve(&self, id: String) -> bool {
        let ready = self.ready_now(&id);
        if ready {
            self.send(Command::Approve(id));
        }
        ready
    }

    pub(crate) fn settings(&self) -> Settings {
        *self.settings.lock().unwrap()
    }

    pub(crate) fn apply(&self, next: Settings) {
        let previous = std::mem::replace(&mut *self.settings.lock().unwrap(), next);
        next.save();
        self.auto_update.store(next.auto_update, Ordering::Relaxed);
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

    pub(crate) fn set_hotkey(&self, on: bool) {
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
                let words = Words::of(&item.title, &item.prompt, item.parts.as_ref());
                rune_notify::post(
                    &rune_notify::Notification::new(item.id.clone(), words.title_within(LINE))
                        .body(words.body())
                        .info("id", item.id.clone())
                        .action("approve", "Approve")
                        .action("deny", "Deny"),
                );
            }
        }
    }

    /// Do not hold `places` when you call it.
    pub(crate) fn update_tray(&self, snap: &Snapshot) {
        let ready = self.places.lock().unwrap().ready(&snap.items, Instant::now());
        let guard = self.tray.lock().unwrap();
        let Some(tray) = guard.as_ref() else { return };
        let enabled = snap.busy.is_none() && snap.link == Link::Connected;
        let mut menu = Vec::new();
        let vault = if snap.link == Link::Connected { snap.vault } else { Vault::Unknown };
        // Each request is a line that names it, with its two answers below.
        for item in snap.items.iter().take(MENU_REQUESTS) {
            let words = Words::of(&item.title, &item.prompt, item.parts.as_ref());
            menu.push(TrayItem::Action { id: format!("name:{}", item.id), label: words.line(LINE), enabled: false });
            for (n, fact) in words.facts.iter().enumerate() {
                menu.push(TrayItem::Action {
                    id: format!("fact:{}:{n}", item.id),
                    label: fact.clone(),
                    enabled: false,
                });
            }
            menu.push(TrayItem::Action {
                id: format!("approve:{}", item.id),
                label: "Approve".into(),
                enabled: enabled && ready.contains(&item.id),
            });
            menu.push(TrayItem::Action { id: format!("deny:{}", item.id), label: "Deny".into(), enabled });
            menu.push(TrayItem::Separator);
        }
        if snap.items.len() > MENU_REQUESTS {
            let more = wording::count(snap.items.len() - MENU_REQUESTS, "more request", "more requests");
            menu.push(TrayItem::action("requests", format!("{more}…")));
            menu.push(TrayItem::Separator);
        }
        match vault {
            Vault::Locked => menu.push(TrayItem::action("unlock-vault", "Unlock vault…")),
            Vault::Unlocked => {
                menu.push(TrayItem::Action { id: "lock-vault".into(), label: "Lock vault".into(), enabled });
            }
            Vault::Unknown | Vault::LoggedOut => {}
        }
        menu.push(TrayItem::action("open", "Open Agent Vault"));
        menu.push(TrayItem::action("settings", "Settings"));
        match &snap.update {
            Some(version) => menu.push(TrayItem::action("install-update", format!("Install update {version}"))),
            None => menu.push(TrayItem::Action { id: "update".into(), label: "Check for updates".into(), enabled }),
        }
        menu.push(TrayItem::Separator);
        menu.push(TrayItem::action("quit", "Quit"));
        tray.set_menu(menu);
        let _ = tray.set_icon(tray_icon(!snap.items.is_empty()));
        tray.set_tooltip(tooltip(snap));
    }

    pub(crate) fn publish(self: &Arc<Self>, snap: Snapshot) {
        // The places and the snapshot change together, and the window and the card get their
        // ready requests in the same update as their snapshot. The updates only go into a
        // queue, so they can wait for no other thread.
        let mut places = self.places.lock().unwrap();
        let now = Instant::now();
        places.note(&snap.items, now);
        let ready = places.ready(&snap.items, now);
        let next = places.next(now);
        let (new_items, became_unpaired, became_paired, became_locked) = {
            let mut last = self.snap.lock().unwrap();
            let known: HashSet<&String> = last.items.iter().map(|i| &i.id).collect();
            let new = snap.items.iter().any(|i| !known.contains(&i.id));
            let unpaired = snap.link == Link::NotPaired && last.link != Link::NotPaired;
            let paired = snap.link == Link::Connected && last.link == Link::NotPaired;
            let locked = snap.vault == Vault::Locked && last.vault != Vault::Locked;
            *last = snap.clone();
            (new, unpaired, paired, locked)
        };
        let for_overlay = snap.clone();
        let ready_for_overlay = ready.clone();
        self.overlay.update(move |c, tx| {
            if new_items {
                tx.animated();
            }
            c.snap = for_overlay;
            c.ready = ready_for_overlay;
        });
        let for_app = snap.clone();
        self.app.update(move |s, tx| {
            if new_items {
                tx.animated();
            }
            if for_app.vault != Vault::Locked {
                s.password.clear();
            }
            if became_unpaired {
                s.confirm_forget = false;
                s.go(Page::Requests);
                tx.focus_when_shown("ticket", false);
            }
            if became_paired {
                s.ticket.clear();
                s.ticket_check = None;
            }
            if became_locked && s.page == Page::Requests {
                tx.focus_when_shown("password", false);
            }
            s.snap = for_app;
            s.ready = ready;
        });
        drop(places);
        if became_unpaired {
            self.app.open();
        }
        self.show_overlay(&snap);
        self.update_tray(&snap);
        self.notify(&snap);
        self.settle_at(next);
    }

    /// Shows the requests as ready when they kept their place for [`SETTLE`].
    fn settle_at(self: &Arc<Self>, at: Option<Instant>) {
        let Some(at) = at else { return };
        {
            let mut deadline = self.settle_deadline.lock().unwrap();
            if deadline.is_none_or(|old| at < old) {
                *deadline = Some(at);
            }
        }
        if self.settle_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let shell = self.clone();
        std::thread::spawn(move || shell.settle());
    }

    /// Waits for each deadline. A publish that comes while this thread runs leaves its deadline
    /// for it, so the app has at most one settle thread.
    fn settle(self: Arc<Self>) {
        loop {
            let at = self.settle_deadline.lock().unwrap().take();
            let Some(at) = at else {
                self.settle_running.store(false, Ordering::Release);
                // A publish that ran before the store left its deadline above; one that runs
                // after the store starts a thread of its own.
                if self.settle_deadline.lock().unwrap().is_some() && !self.settle_running.swap(true, Ordering::AcqRel) {
                    continue;
                }
                return;
            };
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            let places = self.places.lock().unwrap();
            let snap = self.snap.lock().unwrap().clone();
            let now = Instant::now();
            let ready = places.ready(&snap.items, now);
            let next = places.next(now);
            let for_overlay = ready.clone();
            self.overlay.update(move |c, _| c.ready = for_overlay);
            self.app.update(move |s, _| s.ready = ready);
            drop(places);
            self.update_tray(&snap);
            if let Some(next) = next {
                let mut deadline = self.settle_deadline.lock().unwrap();
                if deadline.is_none_or(|old| next < old) {
                    *deadline = Some(next);
                }
            }
        }
    }
}

/// What the tray icon says under the pointer: the state, and the open requests if there are any.
pub(crate) fn tooltip(snap: &Snapshot) -> String {
    let (state, _) = wording::status(snap);
    let state = state.trim_end_matches('…');
    match snap.items.len() {
        0 => format!("{} · {state}", install::NAME),
        n => format!("{} · {state} · {}", install::NAME, wording::count(n, "request", "requests")),
    }
}

pub(crate) fn tray_icon(alert: bool) -> TrayIcon {
    let pixels: &[u8] =
        if alert { include_bytes!("../assets/tray-alert-32.rgba") } else { include_bytes!("../assets/tray-32.rgba") };
    TrayIcon::rgba(32, 32, pixels.to_vec())
}
