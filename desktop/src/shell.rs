//! Everything outside the views: the tray, the corner card, the notifications, the hotkey and
//! the settings. The network thread publishes each change here.

use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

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
}

impl Shell {
    pub(crate) fn send(&self, command: Command) {
        let _ = self.commands.send(command);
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
                    &rune_notify::Notification::new(item.id.clone(), words.title.clone())
                        .body(words.body())
                        .info("id", item.id.clone())
                        .action("approve", "Approve")
                        .action("deny", "Deny"),
                );
            }
        }
    }

    pub(crate) fn update_tray(&self, snap: &Snapshot) {
        let guard = self.tray.lock().unwrap();
        let Some(tray) = guard.as_ref() else { return };
        let enabled = snap.busy.is_none() && snap.link == Link::Connected;
        let mut menu = Vec::new();
        let vault = if snap.link == Link::Connected { snap.vault } else { Vault::Unknown };
        // Each request is a line that names it, with its two answers below.
        for item in snap.items.iter().take(MENU_REQUESTS) {
            let words = Words::of(&item.title, &item.prompt, item.parts.as_ref());
            menu.push(TrayItem::Action { id: format!("name:{}", item.id), label: words.line(64), enabled: false });
            menu.push(TrayItem::Action { id: format!("approve:{}", item.id), label: "Approve".into(), enabled });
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

    pub(crate) fn publish(&self, snap: Snapshot) {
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
            if snap.vault != Vault::Locked {
                s.password.clear();
            }
            if became_unpaired {
                s.confirm_forget = false;
                s.go(Page::Requests);
                tx.focus_when_shown("ticket", false);
            }
            if became_paired {
                s.ticket.clear();
            }
            if became_locked && s.page == Page::Requests {
                tx.focus_when_shown("password", false);
            }
            s.snap = snap;
        });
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
