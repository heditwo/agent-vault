//! agent-vault desktop: approve agent requests from the tray, a corner card, or a notification.
//! `cargo run -- --snap target/pending.png --scene pending` renders the window headless.
//!
//! | Module | Contents |
//! | --- | --- |
//! | `net` | Starts the connection to the broker (`agent-vault-client`) with this app's files. |
//! | `shell` | The tray, the corner card, the notifications, the hotkey. |
//! | `wording` | The words for a request and for the state. |
//! | `state`, `ui` | What the window shows, and how. |
//! | `install`, `settings` | The install in `%LocalAppData%`, updates, and the saved settings. |

#![cfg_attr(windows, windows_subsystem = "windows")]

mod install;
mod net;
mod settings;
mod shell;
mod state;
mod ui;
mod wording;

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

use net::{Busy, Command, Link, Notice, Snapshot, Vault};
#[cfg(windows)]
use rune::WindowHandle;
use rune::{App, AppSpec, OverlayHandle, OverlayOptions, OverlaySpec, Titlebar, Tray, TrayEvent, TrayItem, TraySpec};
use settings::Settings;
use shell::{Shell, tray_icon};
use state::{Card, Page, SAMPLE_BROKER, State, locked, parts, sample, sample_history, settle};
use ui::{CARD_ROOM, CARD_WIDTH, TITLEBAR, card, on_key, view};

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

fn connected(s: &mut State) {
    s.snap.link = Link::Connected;
    s.snap.broker = Some(SAMPLE_BROKER.into());
    s.snap.vault = Vault::Unlocked;
}

fn offline(s: &mut State) {
    s.snap.link = Link::Offline("The vault machine did not answer.".into());
}

/// A request with the longest values that the broker sends, and one from a broker older than
/// the parts of a prompt.
fn long_values(s: &mut State) {
    sample(s);
    let parts = s.snap.items[0].parts.as_mut().unwrap();
    parts.host = "…ogin.accounts.identity.a-very-long-company-name.example.com".into();
    parts.item =
        "A login with a long name for a work account (firstname.lastname@a-long-company.example.com) at the company"
            .into();
    parts.caller = "a-project-with-a-very-long-directory-name …4f2a".into();
    parts.reason = "Sign in to check the result of the nightly build, then open the page with the failed tests and read the log of each one to find the cause of the failure".into();
    parts.facts = vec!["Also gives the one-time codes.".into(), "The page is not encrypted (http).".into()];
    s.snap.items[1].parts = None;
    s.snap.items[1].prompt = "shop.example: card Visa (Visa •••• 4242). Reason: Pay for order 1234".into();
}

/// A TOTP key that replaces a saved one, for a site of 64 characters with no hyphen, the
/// longest that the broker sends.
fn replace(s: &mut State) {
    sample(s);
    s.snap.items[0] = agent_vault_protocol::Item {
        id: "c3".into(),
        title: "Agent wants to REPLACE a TOTP key".into(),
        prompt: String::new(),
        expires_in: 170,
        parts: parts(
            "totp_replace",
            "diamondcatz …4f2a",
            "signin.accountsecurityverification.examplebankingcorporation.com",
            "Example Bank (firstname.lastname@examplebankingcorporation.com)",
            "Turn on two-step login after the password change",
        )
        .map(|parts| agent_vault_protocol::Parts {
            facts: vec!["Replaces the saved TOTP key.".into(), "The page is not encrypted (http).".into()],
            ..parts
        }),
    };
    settle(s);
}

type Scene = (&'static str, fn(&mut State));

/// What the window shows in each state, for `--snap --scene NAME`.
const SCENES: &[Scene] = &[
    ("connecting", |_| {}),
    ("setup", |s| s.snap.link = Link::NotPaired),
    ("setup-error", |s| {
        s.snap.link = Link::NotPaired;
        s.ticket.replace_text("av1.4d3079e…");
        s.snap.pair_error = Some("This ticket is not valid or expired. Run 'agent-vault device add' again.".into());
    }),
    ("setup-check", |s| {
        s.snap.link = Link::NotPaired;
        s.ticket.replace_text(format!("av1.{SAMPLE_BROKER}.{}", "x".repeat(32)));
        s.check_ticket();
    }),
    ("setup-bad-ticket", |s| {
        s.snap.link = Link::NotPaired;
        s.ticket.replace_text("av1.4d3079e…");
        s.check_ticket();
    }),
    ("empty", connected),
    ("pending", sample),
    // The first request has just come to its place, so Approve and Enter wait.
    ("pending-new", |s| {
        sample(s);
        s.ready.clear();
    }),
    ("pending-busy", |s| {
        sample(s);
        s.snap.busy = Some(Busy::Approve("a1".into()));
    }),
    ("long", long_values),
    ("replace", replace),
    ("offline", offline),
    ("offline-forget", |s| {
        offline(s);
        s.confirm_forget = true;
    }),
    ("update", |s| {
        sample(s);
        s.snap.update = Some("2408c73".into());
    }),
    ("update-installing", |s| {
        connected(s);
        s.snap.update = Some("2408c73".into());
        s.snap.busy = Some(Busy::Update);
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
    ("locked-pending", |s| {
        sample(s);
        s.snap.vault = Vault::Locked;
    }),
    ("logged-out", |s| {
        s.snap.link = Link::Connected;
        s.snap.vault = Vault::LoggedOut;
    }),
    ("notice", |s| {
        connected(s);
        s.snap.notice = Some(Notice { text: "Agent Vault is up to date.".into(), error: false });
    }),
    ("notice-error", |s| {
        sample(s);
        s.snap.notice = Some(Notice { text: "This request was already answered or expired.".into(), error: true });
    }),
    ("history", sample_history),
    ("history-empty", |s| {
        connected(s);
        s.page = Page::History;
        s.snap.history = Some(Vec::new());
    }),
    ("settings", |s| {
        connected(s);
        s.page = Page::Settings;
    }),
    ("settings-locked", |s| {
        locked(s);
        s.page = Page::Settings;
    }),
    ("settings-forget", |s| {
        connected(s);
        s.page = Page::Settings;
        s.confirm_forget = true;
    }),
    ("settings-update", |s| {
        connected(s);
        s.page = Page::Settings;
        s.snap.update = Some("2408c73".into());
    }),
    ("settings-unpaired", |s| {
        s.snap.link = Link::NotPaired;
        s.page = Page::Settings;
    }),
    ("card", |s| {
        sample(s);
        s.snap.items.truncate(1);
        s.card_preview = true;
    }),
    ("card-more", |s| {
        sample(s);
        s.card_preview = true;
    }),
    ("card-long", |s| {
        long_values(s);
        s.snap.notice = Some(Notice { text: "This request was already answered or expired.".into(), error: true });
        s.card_preview = true;
    }),
    ("card-replace", |s| {
        replace(s);
        s.card_preview = true;
    }),
    ("card-new", |s| {
        sample(s);
        s.ready.clear();
        s.card_preview = true;
    }),
];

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
        scenes: SCENES,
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
            // The card has room for its shadow around it, so the window sits in the corner itself.
            // The height follows the card.
            size: (CARD_WIDTH + 2.0 * CARD_ROOM, 0.0),
            edge: rune::ScreenEdge::Bottom,
            margin: 0.0,
            align: rune::Align::End,
            inset: 0.0,
            interactive: true,
            view: card,
        }
        .options(OverlayOptions::default())
        .fit_content_height(),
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
        places: Mutex::default(),
        settle_deadline: Mutex::default(),
        settle_running: std::sync::atomic::AtomicBool::new(false),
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
            // A notification that was not on screen for long opens the window in place of an
            // approval, so the person sees which request it is.
            (Some("approve"), Some(id)) => {
                if !clicks.approve(id) {
                    clicks.app.open();
                }
            }
            (Some("deny"), Some(id)) => clicks.send(Command::Deny(id)),
            _ => clicks.app.open(),
        }
    });

    let menu = shell.clone();
    let tray = Tray::new(
        TraySpec::new(APP_ID, install::NAME, tray_icon(false)).tooltip(shell::tooltip(&Snapshot::default())).menu(
            vec![TrayItem::action("open", "Open Agent Vault"), TrayItem::Separator, TrayItem::action("quit", "Quit")],
        ),
        move |event| match event {
            TrayEvent::Activate { .. } => menu.app.open(),
            TrayEvent::Menu(id) => match id.split_once(':') {
                Some(("approve", item)) => menu.send(Command::Approve(item.to_owned())),
                Some(("deny", item)) => menu.send(Command::Deny(item.to_owned())),
                _ => match id.as_str() {
                    "open" => menu.app.open(),
                    "requests" => {
                        menu.app.update(|s, _| s.go(Page::Requests));
                        menu.app.open();
                    }
                    "settings" => {
                        menu.app.update(|s, _| s.go(Page::Settings));
                        menu.app.open();
                    }
                    "unlock-vault" => {
                        menu.app.update(|s, tx| {
                            s.go(Page::Requests);
                            tx.focus_when_shown("password", false);
                        });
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
    // Also at the first start: the switch is on for a new install.
    if cfg!(windows) {
        install::set_autostart(settings.start_with_windows);
    }
    app.run();
}
