//! agent-vault desktop: approve agent requests from the tray, a corner card, or a notification.
//! `cargo run -- --snap target/pending.png --scene pending` renders the window headless.
//!
//! | Module | Contents |
//! | --- | --- |
//! | `net` | The connection to the broker, and the commands it runs. |
//! | `shell` | The tray, the corner card, the notifications, the hotkey. |
//! | `state`, `ui` | What the window shows, and how. |
//! | `install`, `settings` | The install in `%LocalAppData%`, updates, and the saved settings. |

#![cfg_attr(windows, windows_subsystem = "windows")]

mod install;
mod net;
mod settings;
mod shell;
mod state;
mod ui;

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

use agent_vault_protocol::HistoryEntry;
use net::{Command, Link, Snapshot, Vault};
#[cfg(windows)]
use rune::WindowHandle;
use rune::{App, AppSpec, OverlayHandle, OverlaySpec, Titlebar, Tray, TrayEvent, TrayItem, TraySpec};
use settings::Settings;
use shell::{Shell, tray_icon};
use state::{Card, Page, State, locked, sample};
use ui::{TITLEBAR, card, on_key, view};

const APP_ID: &str = "agent-vault.desktop";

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
    let headless = std::env::args().any(|a| {
        a.starts_with("--snap") || a.starts_with("--tree") || a == "--list-scenes" || a.starts_with("--script")
    });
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
            ("locked", locked),
            ("locked-typed", |s| {
                locked(s);
                s.password.replace_text("hunter2-secret");
            }),
            ("locked-error", |s| {
                locked(s);
                s.snap.unlock_error = Some("The master password is wrong.".into());
            }),
            ("logged-out", |s| {
                s.snap.link = Link::Connected;
                s.snap.vault = Vault::LoggedOut;
            }),
            ("locked-pending", |s| {
                sample(s);
                s.snap.vault = Vault::Locked;
            }),
            ("settings-unlocked", |s| {
                s.snap.link = Link::Connected;
                s.snap.vault = Vault::Unlocked;
                s.page = Page::Settings;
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
        TraySpec::new(APP_ID, install::NAME, tray_icon(false)).tooltip("Agent Vault: no open requests").menu(vec![
            TrayItem::action("open", "Open Agent Vault"),
            TrayItem::Separator,
            TrayItem::action("quit", "Quit"),
        ]),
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
                    "unlock-vault" => {
                        menu.app.update(|s, _| s.page = Page::Requests);
                        menu.app.open();
                    }
                    "lock-vault" => menu.send(Command::LockVault),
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
